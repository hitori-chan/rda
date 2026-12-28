# Commands

Every command, its options and the fields of its rows. [Syntax](SYNTAX.md)
has what they share: targets, filters, output formats, global options
and exit codes. The [Guide](GUIDE.md) goes by task instead. The examples
are piped output, most from an arm64e kext.

| | Command | For |
|---|---|---|
| [Databases](#databases) | [open](#rda-open), [info](#rda-info) | open a binary or a cache; its summary |
| | [ls](#rda-ls), [use](#rda-use) | the workspace's databases; its default |
| | [save, close, status](#rda-save-rda-close-rda-status) | save one; stop its IDA process; what each process runs |
| | [rm](#rda-rm), [prune](#rda-prune) | delete databases, or what nothing needs |
| [Code](#code) | [dis](#rda-dis), [dec](#rda-dec) | assembly; C, and a function's memory accesses |
| | [fn](#rda-fn), [class](#rda-class) | functions; C++ classes, vtables and members |
| | [xref](#rda-xref), [cg](#rda-cg) | references; callers and callees |
| | [addr](#rda-addr) | what is at an address |
| [Data](#data) | [mem](#rda-mem) | segments; bytes and typed values |
| | [sym](#rda-sym), [str](#rda-str), [type](#rda-type) | names; strings; types |
| | [find](#rda-find) | text, bytes, constants, instructions, calls, lines of C |
| [Annotations](#annotations) | [lvar](#rda-lvar), [cmt](#rda-cmt), [tag](#rda-tag) | local variables; comments; tags |
| | [patch](#rda-patch) | patches, and the patched binary |
| | [undo](#rda-undo), [export](#rda-export) | take writes back; write them as commands |
| [Tools](#tools) | [diff](#rda-diff) | compare functions, data, databases, kernelcaches |
| | [py](#rda-py), [batch](#rda-batch) | Python in IDA; many commands in one go |
| [Setup](#setup) | [cfg](#rda-cfg), [doctor](#rda-doctor), [gui](#rda-gui), [help](#rda-help) | settings; checks; the GUI plugin; help |

## Databases

### rda open

Opens a binary, a kernelcache, a dyld shared cache or an `.i64`, and
records it in the workspace by an alias. Without FILE it opens the `-d`
database, else the workspace's default.

```text
rda open [FILE | ALIAS] [--kext BUNDLE... | --image IMAGE... | --arch ARCH] [--processor NAME] [--base ADDR]
         [--btf VMLINUX] [--name ALIAS | --no-alias] [--no-recover | --recover] [--fresh]
```

| Option | Meaning |
|---|---|
| `--name ALIAS` | the alias (default: the file's name without its extension, the kext's or the image's; numbered, `kext_2`, when another file has it). An `.i64` gets an alias only with this |
| `--no-alias` | record nothing: no alias, no default |
| `--kext BUNDLE` | a kernelcache's kext to load, with the kernel and the kexts it links against (`com.apple.AGXG15C` or `AGXG15C`); repeatable |
| `--image IMAGE` | a dyld shared cache's image to load: its install path, or the path's last part (`BiometricSupport`, `libobjc.A`); repeatable |
| `--arch ARCH` | a fat Mach-O's slice (`arm64`, `x86_64`, `arm64e`, …), its alias `NAME_ARCH`. Without it IDA opens the first, and a note names the others; a thin file of that architecture opens as it is |
| `--processor NAME`, `--base ADDR` | how to read a file in no format IDA knows ([a raw image](GUIDE.md#code-ida-missed-or-misread)): its processor, as IDA's `-p` takes it (`arm:ARMv7-M`, `mipsb`, `ppc`), and the address it is loaded at, a multiple of 0x10 (default 0). Only for a new database: with `--fresh` for a file that has one |
| `--btf VMLINUX` | the kernel a Linux module was built for, whose [types](PASSES.md#a-kernels-own-types) its own go with: the `vmlinux`, or a copy of its `/sys/kernel/btf/vmlinux`. Without it rda looks for the module's release among the running and the installed kernels |
| `--no-recover`, `--recover` | skip the [recovery passes](PASSES.md#recovery-passes), or run them again |
| `--fresh` | build the database again from the input; the old one is moved aside |

| Field | Meaning |
|---|---|
| `database`, `default` | the alias, and whether it is the default; for a database without one, the path that names it (a cache's kexts or images: their `.i64`'s) |
| `recorded`, `seconds` | the workspace file, when the open changed it; how long the open took |
| `input`, `arch`, `idb` | the file, its slice, and the `.i64` |
| `sha256`, `processor`, `file_type`, `functions`, `segments`, `images` | as in [`info`](#rda-info) |
| `functions_added` | the functions the passes found |
| `functions_unwound` | the functions the unwind table names that IDA had left out or run into another |
| `parts_moved` | the parts of functions, elsewhere in the program, that IDA had given to another function (Windows), or made one of (`f.cold`) |
| `functions_uncalled` | the functions made that nothing calls: only a pointer refers to them, others end with a jump to them, or nothing refers to them |
| `noreturn_unwound` | the callees that table shows never return |
| `functions_split` | the functions IDA ran into others that the passes made again |
| `virtual_calls`, `virtual_named` | the virtual calls, and those whose method rda named |
| `fixups` | the pointers written by applying a Mach-O's chained fixups, where IDA left them as in the file (a firmware's) |
| `relocations` | the jumps and addresses of a RISC-V object file IDA had left for a linker to write |
| `static_keys`, `warnings` | the static keys and warnings of a Linux kernel or module whose code goes on where [only its tables say](PASSES.md#the-linux-kernel) |
| `outlined` | the parts of several functions that the compiler made one of ([their C has them in place](PASSES.md#code-a-compiler-outlined)) |
| `variadic` | the functions with a variable number of arguments, given a prototype with `...` |
| `btf_types`, `btf_prototypes` | the types read from a Linux kernel's or module's [BTF](PASSES.md#a-kernels-own-types), and the functions given a prototype from there |
| `segments_classed` | the segments IDA classed as data that hold code (a protected Mach-O's), their functions made |
| `bss_bytes` | a raw image in an ELF: the memory past the image the code reaches, mapped as `.bss` |
| `go_prototypes`, `go_tags` | a Go program's functions given their exact parameters, and structures' members given their tags |

```console
$ rda open goclient
database       goclient
default        true
recorded       /home/me/work/.rda.toml
input          /home/me/work/goclient
idb            /home/me/.local/share/rda/db/goclient-5f0b825b/goclient.i64
sha256         5f0b825b7d18261c44e4a4353e5d2b6f34f943abf9dc0b91fca745a21927a18b
processor      ARM
file_type      Mach-O file (EXECUTE). ARM64
functions      1749
segments       17
virtual_calls  131
go_prototypes  1103
go_tags        3
seconds        17.8
```

### rda info

Shows the database's summary.

```text
rda info [--strings] [--fields A,B]
```

`--strings` counts the strings too.

| Field | Meaning |
|---|---|
| `database`, `input`, `sha256` | the `.i64`, the file it was made from, and that file's hash |
| `input_missing` | that file isn't there any more |
| `file_type`, `processor`, `bits`, `endian`, `compiler` | the format, and what it is built for |
| `imagebase`, `min_address`, `max_address`, `entry` | the addresses |
| `functions`, `segments`, `names`, `imports`, `exports`, `strings` | how many |
| `images` | a cache's images here |
| `analysis` | IDA's: `complete` or `running` |
| `btf` | the kernel a Linux module's types were read with |
| `recovered`, `passes_failed` | what the passes found, by count; those that stopped, with the error. `vtable_types_refused`: the classes whose structure IDA refused a vtable member in |

### rda ls

Lists the workspace's databases.

```text
rda ls [--all] [--check]
```

| Option | Meaning |
|---|---|
| `--all` | every database in rda's store too; the last line says what the store holds and what [`rda prune`](#rda-prune) would free |
| `--check` | open each save with IDA to test it (11 s for one of 528 MB) |

| Field | Meaning |
|---|---|
| `database`, `default` | its alias; the workspace's default |
| `path` | the input, relative to the workspace |
| `size`, `saved` | the `.i64`'s size and last save; none when there is no database yet, and the next command makes it |
| `open`, `pid`, `gui` | an IDA process has it open; that is IDA's GUI |
| `kexts`, `images`, `arch` | the kexts, images or slice it is of |
| `kernel`, `header` | a kernelcache's kernel database, a dyld cache's header database |
| `gone` | the input isn't there any more (moved, deleted, another build in its place) |
| `missing` | neither the alias's input nor a database of it is found |
| `prev` | bytes of the save before the last, kept until the last one is checked |
| `aside` | how many crash, damaged and replaced copies are beside it |
| `idb` | where the `.i64` is, with `--all` or `--fields idb` |
| `check` | with `--check`: `ok`, `damaged: …` or `not checked: …` |

### rda use

Makes DB the workspace's default; without DB, prints the default.

```text
rda use [DB]
```

A binary or an `.i64` that has no alias yet gets one.

### rda save, rda close, rda status

| Command | Does |
|---|---|
| `rda save` | write the database to its `.i64` |
| `rda close [--no-save] [--force]` | save, and stop the IDA process |
| `rda status` | list the IDA processes rda can reach |

| Option | Meaning |
|---|---|
| `--no-save` | drop what changed since the last save |
| `--force` | stop even a busy or stuck process |

| Field of `status` | Meaning |
|---|---|
| `database`, `idb`, `pid`, `port` | the database, and its IDA process |
| `state`, `since` | `idle`, `busy` or `stuck` (work waits on IDA's main thread, which has used no CPU for a minute), and since when |
| `running`, `client` | the command it runs, and that command's pid |
| `doing` | what in it may take long: `decompiling F (ADDR)`, a recovery pass, IDA's analysis |
| `stalled` | how long a stuck process's main thread has used no CPU |
| `building` | a [build in the background](#background-builds), and how far |
| `backend`, `managed` | `idalib`, `idat` or `gui`; started on demand, exits when idle |

A database open in IDA's GUI is refused. `close --force` goes as far as
it must, and says how far:

1. If the process takes the close within 5 s, it closes as usual.
2. Else SIGTERM (not with `--no-save`): ida-nexus ends the command
   running and saves as it exits.
3. If the main thread then uses no CPU for 10 s, or after 2 minutes,
   SIGKILL. The database is back at its last save. The message names the
   changes that save lacks, and what IDA had unpacked is in
   `DB.i64.crash-<secs>/`.

### rda rm

Deletes databases rda made, and forgets their aliases.

```text
rda rm DB... [--force]
```

- Each must be closed. If one is refused, none is deleted.
- One that **holds work** is kept unless `--force`, and the refusal
  shows the first lines of it. Work is what [`rda export`](#rda-export)
  writes or says it can't write, but for another image's names ([Copying
  names](#copying-names)).
- One of several aliases of a database goes alone; name them all to
  delete it.
- What it deletes is [logged](#what-was-deleted).

### rda prune

Deletes what rda's store keeps that nothing needs. It lists what would
go, and asks.

```text
rda prune [--gone] [--unused DAYS] [--force] [-n | -y]
```

| Option | Meaning |
|---|---|
| (always) | previous saves, each once IDA opens the save after it (seconds each); folders a first open that failed left; caches of a save that is no longer its database's |
| `--gone` | also the databases whose input is gone: nothing can build them again |
| `--unused DAYS` | also the databases no command used for DAYS days (`60` or `60d`), and copies set aside that long ago |
| `--force` | with those two: databases that hold work too |
| `-n`, `--dry-run` | say what would go, without the checks, and delete nothing |
| `-y`, `--yes` | don't ask |

- **The question** needs a terminal. Without one, `prune` deletes
  nothing and exits 0, unless `--yes` is given. Only what was listed
  goes.
- **What stays**: a database open in IDA, and one that holds work, as
  for [`rda rm`](#rda-rm) (an IDA process opens each to look).
- **Unused** goes by the last command that used the database or its last
  save, whichever is later: one that was only read is used. A kernel's
  or header's counts as used as recently as those made from it.
- An unused database keeps its alias, and the next command on it builds
  it again. The alias of one whose input is gone is forgotten.

| Field | Meaning |
|---|---|
| `kind` | `database`, `prev` (a previous save), `crash`, `damaged`, `replaced` (a copy set aside), `folder`, `c`, `index`, `diff`, `export` (caches), `check`, `fresh` (what an interrupted check or `export --fresh` left) |
| `size`, `path` | the bytes freed, and what went |
| `database` | the workspace's alias for it |
| `why` | `its input is gone: PATH`, `unused 75 days`, `set aside 90 days ago`, … |

```console
$ rda prune -n --gone --unused 60
kind=database  size=172926  database=hello2  why=its input is gone: /home/me/work/hello2  path=/home/me/.local/share/rda/db/hello2-36768cc0/hello2.i64
kind=database  size=184402  database=switch  why=unused 75 days  path=/home/me/.local/share/rda/db/switch-124faf03/switch.i64
kind=prev  size=156790  database=hello  why=once IDA opens the save after it  path=/home/me/.local/share/rda/db/hello-46dcf392/hello.i64.prev
[rda] would free 514 KB: 2 databases, 1 previous save; nothing was deleted (a previous save goes once the save after it opens, a database only if it holds no work)
```

#### What was deleted

`prune` and `rm` log each database, previous save and copy set aside
they delete in `~/.local/share/rda/deleted.jsonl`: `time`, `command`,
`kind`, `path`, `size`, `why`, and `input`, the file a database was made
from. `rda open` on that file makes a new one.

## Code

### rda dis

Disassembles from an address, around one, or a whole function.

```text
rda dis ADDR [-n N | --end ADDR | -C N]
```

| Option | Meaning |
|---|---|
| `-n N` | how many instructions (default 20; a function: all of it); `--count N` too |
| `--end ADDR` | up to this address, inclusive; `rda dis 0x1000..0x1040` too |
| `-C N`, `--context N` | N instructions on each side, `>` marking ADDR; for a function, N before and after it |

- With `-o json` an instruction is a row: `address`, `label` (the name
  there), `bytes`, `prefix` (x86's `lock`, `rep`), `mnemonic`,
  `operands`, `comment`, `refs` (what the operands don't show: a
  string's text, a virtual call's method), `at` (the one `-C` is around)
  and `undefined` (bytes IDA left undefined).
- A variable's load prints its name (`LDR X8, qword_FFFFFC00000C3750`)
  where IDA prints the file's value (`LDR X8, =0`).
- Undefined bytes get a line of their own, `; 0x40c bytes undefined`.
  For those in code no function holds, a note gives the `rda fn create`
  that makes a function there.

```console
$ rda dis fffffe0008e2d88c -C 2
  fffffe0008e2d884  f10308aa  MOV     X17, X8
  fffffe0008e2d888  d158f6f2  MOVK    X17, #0xB2C6, LSL#48
> fffffe0008e2d88c  31093fd7  BLRAA   X9, X17  ; AGXFirmware::bootFirmware
  fffffe0008e2d890  c0020034  CBZ     W0, loc_FFFFFE0008E2D8E8
  fffffe0008e2d894  700240f9  LDR     X16, [X19]
```

### rda dec

Decompiles functions to C with Hex-Rays.

```text
rda dec FUNC... [[--lines A:B] [--grep RE] | --at ADDR | --case N] [-C N] [--addr] [--no-locals] [--raw] [--mba] [--out FILE|DIR/]
```

| Option | Meaning |
|---|---|
| `--grep RE` | the lines matching RE, numbered, any case |
| `--lines A:B` | lines A to B, numbered (`A:` to the end) |
| `--at ADDR` | the statement holding ADDR, marked `>`, and the lines around it (FUNC optional) |
| `--case N` | a switch's case N (`0x40`, `64`, an enum's member, `default`): its lines (those of the next label for one that shares its body), then those of the labels its gotos go to. Without such a case, the lines that compare with N (a compiler makes `if`s of some switches). Values are compared: `0x41` finds the `case 'A':` Hex-Rays prints, `-7` its `0xFFFFFFF9` |
| `-C N`, `--context N` | lines around each `--grep` match (default 0) or `--at` (default 3) |
| `--out FILE`, `--out DIR/` | write the C to a file, or one file per function |
| `--no-locals` | leave out the local variables' declarations |
| `--addr` | each line's address in front of it |
| `--raw` | every line as Hex-Rays prints it: each local's register or stack slot, and no [fold rules](GUIDE.md#fold-inlined-idioms), Go's own code's included |
| `--mba` | with IDA's gooMBA: [mixed boolean-arithmetic](#mixed-boolean-arithmetic) made plain |

- **Many functions**: FUNC `-` reads them from stdin, a line's first
  column each (`rda fn ls 'AGX*Queue' | rda dec - --out queues/`). Each
  has the command's time (60 s with `--timeout 0`), and its file is
  written as it is made. One with no C is left out, counted in the last
  line, its reason on stderr.
- **Line numbers** are always those of the whole C, however much of it
  is printed; the lines that declare locals have none. Locals of one
  type share a line (`__int64 v5, v6, result;`), but for those with a
  comment.
- **Missing code**: when the C leaves out instructions (Hex-Rays found
  them unreachable), a note says how many and where they start, and names
  the functions whose calls went with them.
- With `-o json` a function is a row: `name`, `address`, `code`, `lines`
  (the C's length, when only some print), `folded` (the fold rules
  applied) and `error` (it has no C).

```console
$ rda dec AGXArmFirmware::bootFirmware --grep timeout -C 1
// AGXArmFirmware::bootFirmware @ fffffe0008e852a0
   54            ext_fffffe0008dde854(
   55              "AGXk: %s:%d:%s: !!! Timeout while waiting for the GPU firmware to come up (%us) at timestamp %llu\n",
   56              "agxk_fwc_arm.cpp",
$ rda dec AppleMesaSEPDriver::performSpecificCommandGated --case 0x40
// AppleMesaSEPDriver::performSpecificCommandGated @ fffffe0009ab2eb4
  329    switch ( *(_WORD *)v16 )
--
>1764      case 0x40:
 1765        if ( *(_WORD *)v14 != 1 )
 …
 1769          goto LABEL_646;
--
  492  LABEL_646:
  493          v204 = v193;
```

#### Mixed boolean-arithmetic

`--mba` decompiles with IDA's gooMBA, which rewrites obfuscated
arithmetic as what it computes, each rewrite proved by z3 (a proof that
runs out of its second is taken as done). On ordinary code it can read
worse (`a1 < 0` as a bit test). Its C isn't kept: `dec` without it and
`find c` see Hex-Rays' alone.

```console
$ rda dec add
// add @ 00401146
__int64 __fastcall add(unsigned int a1, int a2)
{
  return (a2 ^ a1) + 2 * (a2 & a1);
}
$ rda dec add --mba
// add @ 00401146
__int64 __fastcall add(unsigned int a1, int a2)
{
  return a1 + a2;
}
```

### rda fn

| Command | Does |
|---|---|
| `fn ls [PATTERN] [--start ADDR] [--end ADDR]` | list functions, those from one address up to another |
| `fn get FUNC [--fields A,B]` | show one function, every field |
| `fn create ADDR... [--end ADDR]` | make functions, one undo point; `--end` is one function's last address; `-` reads the addresses from stdin |
| `fn rm FUNC` | delete a function, by its name or its start; its code stays |
| `fn gaps` | list the runs of code no function holds |
| `fn mem FUNC... [--depth N] [--via ACCESSOR]... [--mba]` | list a function's [loads and stores](#memory-accesses), system registers' too; `-` reads the functions from stdin |

| Field | Meaning |
|---|---|
| `address`, `name`, `size` | the entry, the name, and the bytes of all its chunks |
| `signature`, `mangled` | the prototype, when the database has one; the mangled name (in `fn ls`, with `--fields`; filters and sorts see them anyway). A prototype nobody set is a guess, and decompiling the function may give it a better one |
| `noret`, `thunk`, `lib` | it never returns; it is a thunk; it is a library function IDA recognised |
| `chunks` | how many pieces, when it is in several |
| `tags` | its [tags](#rda-tag) |

`fn get` adds `end` (the last address), `ranges` (the chunks), `refs_to`
(how many references to it), `calls` (how many it makes), `comment`, and
`inside`: other functions' entry points IDA took into its code. A note
says how to make them functions again.

`fn gaps` rows are `address`, `loc`, `size`, `insns` (how many
instructions), `first` (the first one) and `padding` (only NOPs, traps
or alignment).

```console
$ rda fn get AGXArmFirmware::bootFirmware
name       AGXArmFirmware::bootFirmware
address    fffffe0008e852a0
size       508
signature  __int64 __fastcall AGXArmFirmware::bootFirmware(AGXArmFirmware *this)
mangled    __ZN14AGXArmFirmware12bootFirmwareEv
end        fffffe0008e8549b
refs_to    6
calls      9
```

#### Memory accesses

`fn mem` reads them from the C, one row per load and store:

| Field | Meaning |
|---|---|
| `address`, `line` | the instruction, and the line of the whole C |
| `kind`, `size` | `load` or `store`, or a `--via` row's `call`; bytes |
| `base`, `offset` | the root pointer (`this`, `a2`, a global) and the byte offset (a bitfield's: its first byte's). A system register's read or write (MRS, MSR) has `base` `sysreg` |
| `expr` | the whole address: `this+0x550`, `*(this+0x15f8)+0x10` |
| `field` | `Struct.member` when the base is a typed pointer |
| `element` | which element from the pointer that member is in, where not its own: `-1` in `p[-1].next`. In an array, or in a structure around the one pointed to (the kernel's `container_of`): the place is right, but `field` isn't its name |
| `index`, `scale` | a variable array index |
| `value` | what a store writes, as the C prints it (`a2 + 1`, `\|= 4`) |
| `use` | the expression a load's value goes into (`if (*v19 == 0x22)`); a store's, when its assignment is inside more (`if ((*p = v))`) |
| `to` | the global a load's value is stored into |
| `cond` | what it runs under, outermost first: `if (a2 & 1)`, an else's `if (!(…))`, a loop's header, a switch's `case N` |
| `function`, `depth` | the function it is in, when there are several; how many calls deep |

`value` and `use` stop at 120 characters.

**`--depth N`** puts each callee's rows where it is called:

- What the caller passes replaces the callee's parameters: a constant, a
  global, a string, an expression of its own parameters, or a local only
  ever set to constants (`0x1f or 0x3f`). A parameter that rests on
  another local keeps its name.
- A callee's `cond` starts with its call's; a call in a loop's condition
  (a poll) puts the loop there.
- Calls are followed into this database's functions, direct or virtual
  (where one method is known), not into those that don't return. A note
  counts the calls through a pointer it couldn't follow, and names the
  methods a virtual call was taken to reach as the only ones here.

```console
$ rda fn mem start --depth 2 -f 'kind = store' --fields function,depth,expr,value,cond -o tsv
function	depth	expr	value	cond
_wr	2	*(a1+0x10)+0x8114	1	
_enable	1	CPM_PWRDN_CTL	1	
_wr	1	*(a1+0x10)+0x8118	a2	if ((a2 & 1) != 0)
_wr	1	*(a1+0x10)+0x100+a2	0	if (a2 >> 4 >= 1); do while (v6 != v5)
```

### rda xref

| Command | Does |
|---|---|
| `xref to ADDR [--all \| --in OTHER]` | list the references to ADDR: calls (virtual ones too), jumps, data |
| `xref from ADDR` | list what one instruction refers to, or each of a function's |

`xref to` takes any [target](SYNTAX.md#targets), and [a vtable slot, a
structure's member, memory or a
selector](SYNTAX.md#memory-slots-and-selectors). An import's symbol and
its stubs answer for each other, and so do a shared library's function
and the stub its own code calls it through. What an ELF's headers and
symbol table refer to is no use of it: `--all` lists it.

| Option | Meaning |
|---|---|
| `--in OTHER` | the references in database OTHER: another image's calls of it |
| `--all` | computed accesses at any index, from every function; the references a Go program's own tables make, and an ELF's headers and symbol table |

| Field | Meaning |
|---|---|
| `from`, `to` | the two ends |
| `loc` | the other end as `name+0xoff` |
| `function` | the function holding `from`, when `--fields` names it |
| `kind` | `call`, `jump`; for data `read`, `write`, `offset` (a pointer to it) |
| `string` | the text a reference points at |
| `via` | what the reference names when it isn't what was asked for: an import's stub or symbol, a library's own stub for its function (`.mark`), the GOT's pointer to a variable (`current_ptr`) |

A virtual call or a message send has:

| Field | Meaning |
|---|---|
| `slot`, `disc`, `method` | the vtable slot, its [PAC discriminator](GUIDE.md#find-virtual-calls), the method it names |
| `vtable` | the vtable a qualified call goes through. On a data row, `vtable` and `slot` say which slot refers to ADDR |
| `maybe` | no discriminator settles which method it calls |
| `targets` | how many functions it may reach, when they are more than 16 |
| `selector`, `send` | an Objective-C message's selector, and `stub`, `msgSend` or `super` ([Guide](GUIDE.md#read-an-objective-c-program)) |

An access rda found in the C or the instructions has these; a reference
into another file's variable, in an object file, its `expr`:

| Field | Meaning |
|---|---|
| `line`, `expr`, `size`, `value`, `use`, `field`, `element` | as in [`fn mem`](#memory-accesses); a computed access's `expr` is in registers (`X8+0x280`) |
| `k` | the index that reaches the target |
| `base` | where its pointer came from: `on entry`, `loaded at F+0x1d4`, `returned at F+0x20`, `from more than one place`, `unknown` (made in a way rda doesn't follow; the offset is the instruction's) |
| `call` | the call that makes it: `memset` and the like |
| `other` | with `--all`: its index starts in another object |

```console
$ rda xref to 0x10835d8
[rda] nothing refers to 010835d8, but 010835d4, 4 bytes below, is read at sub_1030A9C+0x68 (and 1 more): a register stepped from there (a post-index, a loop) may reach 010835d8 with no reference (`rda xref to 010835d4`)
no results
```

#### Computed accesses

`xref to` a data address, or to a [member of a table's
records](SYNTAX.md#memory-slots-and-selectors) (`'g[0x2D*$k + 0x50]'`),
lists the accesses at addresses the code computes, with pairs, atomics
and calls of memset or memcpy with a constant size. `$k` indexes the
table by the type `dec` prints it with (`G[…]`), or in bytes
(`*(&G + 0x168*$k + 0x280)`). Code that reads the table's address from
the global offset table is followed too.

An index may belong to another table. What is listed goes by where the
access starts, a loop's first turn or an index of 0:

| The access starts | Listed |
|---|---|
| in the data item holding the target | at any index |
| elsewhere in the target's object | at an index up to 64 |
| in a structure or array someone typed | up to the type's end |
| in another object | never, but for one or two records before the table (`table[i - 1]`) and an index down from its end |

- **An object** starts at a symbol the database was opened with, at a
  string or at a section's start, and ends where its type does or the
  next begins; a name given since doesn't count. In an object file
  `theirs+0x10` is a place in the undefined symbol `theirs`, whatever
  its size.
- **An index the code doesn't bound** counts from 0 up, so
  `table[i + 8]` is listed from `table[8]` on; `--all` lists it below
  too.
- **A loop down a table** may name the next one (`next-0x10-0x10*k`):
  the row is still the table's.
- **A note counts** what the second and third rows leave out, but not
  the last, and with `$k` the code that goes over the table in steps of
  another size than a record (a copy by words). `--all` lists it all,
  the last row marked `other`.
- **At most 256 functions** are read, the nearest first
  (`-f 'function ~ NAME'` reads those you name).
- **Not here** but under `'*($p + N)'`: an access through a pointer the
  function was given.

### rda cg

| Command | Does |
|---|---|
| `cg callers FUNC [--depth N]` | show the functions that call FUNC |
| `cg callees FUNC [--depth N]` | show the functions FUNC calls |

`--depth N` goes N levels (default 1), and `-o tree` nests them. Each
function appears once, at its first depth.

| Field | Meaning |
|---|---|
| `name`, `address` | the caller or callee |
| `call_site` | the first call |
| `depth`, `parent` | its level; past the first, the function it was reached from |
| `virtual`, `send` | a virtual call; an Objective-C send's form |
| `slot`, `disc`, `maybe`, `targets` | as in [`xref`](#rda-xref), of a virtual call whose method is no function here |

```console
$ rda cg callers AGXFirmware::bootFirmware --depth 2 -o tree
AGXAccelerator::systemDidWake (fffffe0008e2d748)  at fffffe0008e2d88c  virtual
  AGXAccelerator::ensurePoweredHardware (fffffe0008e2d31c)  at fffffe0008e2d3cc
AGXAccelerator::createHardwareMappingsAndBootFirmware (fffffe0008e3fa38)  at fffffe0008e4019c  virtual
```

### rda addr

Describes addresses, one row each.

```text
rda addr ADDR...
```

| Field | Meaning |
|---|---|
| `address`, `loc` | the address, and `name+0xoff`: the function holding it, else the item or the nearest symbol, else `segment+0xoff` |
| `symbol`, `mangled`, `kind`, `public`, `weak` | the name exactly there, and what [`sym ls`](#rda-sym) says of it |
| `function`, `function_offset` | the function holding it, and how far in |
| `code`, `code_address` | the instruction covering it; where that starts, when not here |
| `data`, `data_address`, `value`, `target` | the data item there: its type, start and value; a pointer's target as `name+0xoff` |
| `points_to` | an undefined pointer-sized slot holding a mapped address |
| `vtable`, `slot` | the vtable slot it is |
| `segment`, `segment_offset`, `perms`, `file_offset` | the segment, the offset in it, its permissions, the offset in the input file |
| `refs_to` | how many references point at it |
| `foreign`, `type` | another image's code (`EXTERN_CALLS`), and its type |
| `error`, `hint`, `input` | an address that is not in the database, or a name nothing has |

`rda addr X --fields loc -o ids` prints just `name+0xoff`.

### rda class

| Command | Does |
|---|---|
| `class ls [PATTERN]` | list C++ classes |
| `class get CLASS [--fields A,B]` | show one class |
| `class slots CLASS` | list its vtables, slot by slot |
| `class fields CLASS` | list the members its methods read and write, as `this + offset` in their C |

`class ls` and `class get`:

| Field | Meaning |
|---|---|
| `class`, `bases` | the name, and its direct bases |
| `size` | an object's, from the OSMetaClass registration, else the `kalloc_type` view |
| `foreign_base` | its base is another image's |
| `vtable`, `slots` | the vtable's address point, and how many slots |
| `metaclass`, `typeinfo` | IOKit's metaclass vtable; the RTTI |
| `ancestors`, `derived`, `pure`, `type` | in `class get`: all its bases, the classes deriving from it, how many slots are pure virtual, its structure |

`class slots`:

| Field | Meaning |
|---|---|
| `slot`, `loc`, `address` | the offset from the address point; the cell as `Class::vtable+0x…`, and its address |
| `target` | what it holds |
| `pure`, `foreign` | pure virtual (`target` is `___cxa_pure_virtual`); another image's method |
| `method` | a pure or foreign slot's method, as the derived classes hold it |
| `base`, `offset` | in the vtable for another base than the first: which one (left out for a virtual base, and where nothing says which: an empty base may be at the same place), and where in an object the pointer to that vtable is |
| `class` | for a class without a vtable: the nearest class deriving from it, whose slot this is |

A class with several bases has a vtable for each. The first base's holds
the class's own methods too: `class ls` and `class get` count its slots.

Two classes may have one name, each in a source file's anonymous
namespace: the second is `Impl_0`, as IDA numbers its symbols. Its
methods are those its vtable holds.

`class fields` rows are `offset`, `size` (the widest access; `sizes`
when they differ), `reads`, `writes` (`++` and `|=` count as both),
`member` (the class type's member there, a base's with its class),
`methods` (how many) and `in` (the first three).

```console
$ rda class slots AGXArmFirmware --limit 2
fffffe0007c46738  slot=0x0  loc=AGXArmFirmware::vtable+0x10  target=AGXArmFirmware::~AGXArmFirmware
fffffe0007c46740  slot=0x8  loc=AGXArmFirmware::vtable+0x18  target=AGXArmFirmware::~AGXArmFirmware
```

## Data

### rda mem

| Command | Does |
|---|---|
| `mem map` | list the segments |
| `mem read ADDR [SIZE] [--as TYPE] [-n N] [--file-offset] [--file-bytes]` | dump SIZE bytes (default 64), or read typed values |

| Option | Meaning |
|---|---|
| `--as TYPE` | `u8`…`u64`, `i8`…`i64`, `f32`, `f64`, `ptr`; a database type; or a layout given inline, stored nowhere (`'struct { u32 n; char name[56]; void *fn; }'`) |
| `-n N`, or `T[N]` | N of them (default 1, or what SIZE bytes hold) |
| `--file-offset` | ADDR is an offset in the input file |
| `--file-bytes` | the input file's bytes, where a loader wrote over them (imports' pointer cells, a memory dump's); not for a structure |

| Rows | Fields |
|---|---|
| bytes | `address`, `size`, `hex`, `ascii`; as a table, a hexdump |
| segments | `name`, `start`, `end` (the last address), `size`, `perms`, `class`, `file_offset` |
| scalars | `address`, `offset`, `value`; an unsigned one is hex, with its `dec` |
| pointers | `address`, `offset`, `value`, `target` (`name+0xoff`); in a vtable `vtable`, `slot` |
| one structure | a row per member: `address`, `offset`, `field` (`hdr.size`, `ring[2].head`), `type`, `value`, a pointer's `target`, a `char *`'s `text` |
| N structures | a row per record: `index`, `address`, then each member by its path |

In a record a pointer reads as the `name+0xoff` it points at (none when
null), and a char array or a `char *` as text, so `-f 'fn EXISTS'` works
on a table. Values are in the database's byte order.

```console
$ rda mem read AGXArmFirmware::vtable+0x10 --as ptr -n 1
fffffe0007c46738  fffffe0008e8c83c  offset=0x0  target=AGXArmFirmware::~AGXArmFirmware  vtable=AGXArmFirmware::vtable  slot=0x0
```

### rda sym

| Command | Does |
|---|---|
| `sym ls [PATTERN] [--all]` | list symbols; `--all` adds IDA's made-up names (`sub_…`, `off_…`) |
| `sym rename ADDR NAME` | name an address |
| `sym rm ADDR` | remove a name; IDA's comes back (`sub_…`) |
| `sym copy OTHER` | name this database's calls into other images (`ext_…`) as OTHER does |

Rows are `name`, `mangled`, `address`, `kind` (`function`, `label`,
`string`, `data`, `import`), `public` and `weak`. [`addr NAME`](#rda-addr)
describes one.

- `sym rename ADDR Class::vtable` stores a vtable's symbol (`_ZTV…`);
  ADDR is the table's start.
- It refuses a name another address holds. An `ext_…` address may take
  an import's: that is the same function, stored as `NAME_0` and printed
  as NAME.

#### Copying names

`sym copy` is for a kext thinned out of a kernelcache. OTHER is the
kernelcache file, or its database. It names the addresses, then each
stub that jumps to one, so the C reads `IOLog(…)`; foreign vtable slots
print the names too. The reply has `named`, `stubs`, `addresses` (how
many this database uses), `confirmed` and `from`. One undo takes it
back.

These names are another image's, so `rda rm` and `rda prune` don't take
them for work of yours. Where the database doesn't record who gave one
(`rda batch` replayed it, or an older rda), the kernelcache's own
symbols tell, when rda has it, or `sym copy` run again (`confirmed`).
One that differs stays yours.

### rda str

| Command | Does |
|---|---|
| `str ls [PATTERN] [--refs]` | list defined strings; `--refs`: with up to 16 places that use each |

Rows are `address`, `value`, `size` (in bytes), `encoding` (`utf-16`,
`utf-32`; none for 8 bits) and `refs`. Text IDA made no string of is
[`find str`](#rda-find)'s to find.

```console
$ rda str ls timeout --refs --limit 1
fffffe000711237b  (29)  gpu-fw-early-wake-timeout-ms  refs=AGXArmFirmware::setupConfig+0x1d8
```

### rda type

| Command | Does |
|---|---|
| `type ls [PATTERN]` | list the database's types |
| `type get TYPE...` | print each type as C, with its members' offsets in comments |
| `type create [C \| -F FILE \| -]` | make types from C, a header (`-F`, `--file`) or stdin; one of the same name is replaced |
| `type rm TYPE...` | delete types, not one that is part of others (a member, a base class, what a typedef names) unless those go too |
| `type field STRUCT OFFSET NAME TYPE` | set the member at OFFSET, replacing what it overlaps (the structure grows past its end); the comment of one there stays |
| `type field STRUCT OFFSET --rm` | remove the member there (of a byte's bit fields, the first) |
| `type apply ADDR TYPE` | set a function's prototype, or the type of data |

| Field | Meaning |
|---|---|
| `name`, `kind`, `size`, `members` | the type, and how many members or enumerators |
| `fixed`, `declared` | a structure of a fixed size; a type only declared, with no members yet |
| `code`, `fields`, `values` | in `type get -o json`: the C, a structure's members, an enum's values |

- **`type create`** takes IDA's extensions: `struct __fixed(0x1e58) X {
  __at(0x550) Y *p; };`, and `__fixed(N)` without `__at` to lay the
  members out in order; and C's `#pragma pack`, on one line with others
  as `_Pragma("pack(push, 1)")`. An error changes nothing, and names the
  member.
- **A name that isn't C's** works as it is when it is one of C++'s or
  Go's (`struct geo::Ring<int> {…}`, `main.Hello *h`), and in backquotes
  whatever it is: `` `(anonymous namespace)::Impl` *p ``. `export`
  writes the backquotes.
- **`type apply`** takes a prototype with or without a name (`int
  (AGXFoo *this, int n)`). It refuses one with fewer parameters than the
  mangled name declares, and to type code as data. It takes one for an
  import too, and gives it to the stub the callers go by: `void __noreturn stop(const char *why)` says of a Windows
  program's what nothing in it shows, that no call of it returns. To
  take that back, `rda undo` to before it: after a prototype without
  `__noreturn`, the callers that IDA ended at the call stay so.
- **`type field`** at an offset inside a class's base is refused, with
  the command for the base: all its derived classes see a member set
  there.

### rda find

| Command | Finds |
|---|---|
| `find str TEXT [--refs]` | strings containing TEXT, then TEXT in memory where no string is defined; 8 bits, UTF-16 and UTF-32, any case |
| `find bytes HEX` | a byte pattern: `"48 8b ?? 05"`, `??` any byte, `4?` any low nibble |
| `find const VALUE [--size N \| --halves]` | a [constant](#constants) in code or data |
| `find insn PATTERN [--regex] [--start ADDR] [--end ADDR]` | instructions whose text in `dis` contains PATTERN, any case and spacing |
| `find sysreg REG [--read \| --write]` | an ARM64 system register's reads and writes, by its encoding (`S3_5_C15_C6_2`) or the name `dis` prints (`TPIDR_EL1`, a PSTATE field's `PAN`), whatever IDA calls it |
| `find calls FUNC [--args]` | the calls of FUNC: direct, tail jumps, virtual ones, an Objective-C selector's sends |
| `find c PATTERN [--regex]` | lines of every function's [decompiled C](#decompiled-c) |
| `find crypto` | crypto and checksum constants (SHA, MD5, AES, CRC, …), then functions named for crypto |

| Option | Meaning |
|---|---|
| `--refs` | each hit with up to 16 places that use it |
| `--size N` | the value's size in data: 1, 2, 4 or 8 bytes (default 4, or 8 if it needs them) |
| `--halves` | each 32-bit half of a 64-bit value on its own; not a half of 0, and one below 0x10000 only near the other |
| `--regex` | PATTERN is a regular expression |
| `--start ADDR`, `--end ADDR` | from one address up to another |
| `--read`, `--write` | the reads (MRS) or the writes (MSR) alone |
| `--args` | each call's arguments, from the C ([Guide](GUIDE.md#collect-the-arguments-a-function-is-called-with)) |

| Rows of | Fields |
|---|---|
| all but `str` and `c` | `address` (a call's: `from`), `loc`; `function` with `--fields` |
| `str` | `address`, `value`, `size`, `encoding`, `refs`; `undefined` for text no string is defined at, `value` being the printable run around it |
| `const` | [`kind`](#constants); `text`, the instruction; `register`, for `built`; `to`, a case's code; `refs`, what uses it in data; `half`, `low` or `high` |
| `insn`, `bytes` | `text`; `bytes` |
| `sysreg` | `access` (`read`, `write`), `encoding` (none for a PSTATE field), `text` |
| `calls` | [`xref to`](#rda-xref)'s, for calls alone; `arg0`, `arg1`, … with `--args` |
| `c` | `function`, `line` (as `dec F --lines` numbers it), `address`, `text` |
| `crypto` | `algorithm`, `kind` (`constant`, `name`), `used_by`, the functions referring to it |

The [Guide](GUIDE.md#search-code-and-data) has examples, how long a
first search takes, and how to narrow one.

```console
$ rda find const 0x550 -f 'kind = displacement' --limit 1
fffffe0008e2a998  loc=AGX3DChannel::init+0x2c  kind=displacement  text=LDR X8, [X8,#0x550]
```

#### Constants

| `kind` | Where |
|---|---|
| `operand` | an operand equal to VALUE, IDA's merged `mov`/`movk` and `adrp`/`add` included |
| `displacement` | a memory operand's offset: `[X19,#0x550]` |
| `built` | AArch64: a register VALUE is built in over several instructions, or a sum or comparison with VALUE that takes two (`ADD X8, X0, #0x12,LSL#12`, then `CMP X8, #0x345`: 0x12345) |
| `address` | an address built in two halves (`ADRP`, then a `@PAGEOFF` use: the row); from 0x10000 up, in the database or not |
| `case` | a case of a switch, at its jump |
| `data` | its bytes in data, at a multiple of its size, up to 4 |

#### Decompiled C

In a cache's database `find c` searches the images the database was
opened for, unless `-f` names one; `-f "image ~ ''"` searches every
image. A hit's line is the one `dec` shows, but for a few functions
whose C Hex-Rays changes from one build to the next ([by how
much](RESEARCH.md#find-c)).

Notes name the functions it couldn't read (`-v` names all):

- those whose calls don't fit a callee's prototype, by that callee: one
  `rda type apply` may bring them all back;
- those Hex-Rays gave up on in its time (60 s): `rda dec F --timeout
  SECONDS` gives one longer, and the next search reads its C.

The first search decompiles every function, those whose instructions use
the pattern's numbers and names first. Out of time (`--timeout`), it
prints the matches it has and exits 1, and notes how many functions they
are from:

```console
$ rda find c '+ 0x240) = ' --timeout 15 --fields function,text
function=AGXCommandQueue::processSegmentKernelCommand  text=*(_OWORD *)(v31 + 0x240) = 0u;
function=AGXCommandQueue::processVRRPatchSubcommands  text=*(_OWORD *)(v13 + 0x240) = 0u;
function=AGXRenderTargetMemoryG15::MetaClass::alloc  text=*(_OWORD *)(v2 + 0x240) = 0u;
[rda] these rows are from the 49 of 3348 functions read so far, those that use 0x240 first
[rda] the C may print +0x240 scaled (`+ 0x90` through a _DWORD *, `+ 0x48` through a _QWORD *) or as a field's name: `rda xref to '*($p + 0x240)'` lists every access at it, from the instructions
error: find c stopped after 15 s, …
```

#### What is indexed

`find const`, `find insn` and `find c` keep what they read on disk,
until the code or the C changes. A write redoes only what it shows in: a
renamed variable one function's C, a name or a prototype that of the
functions referring to it. A changed local type redoes all the C.

#### Background builds

An index, or `find c`'s C, that isn't built when the command's time runs
out, or when SIGTERM stops it (`timeout 60 rda …`), goes on being built
in the same IDA process, a slice at a time, so other commands still get
through. The same command answers at once when it is done; run before
then, it goes on with that build. `rda status` shows it. `kill PID` stops
it, and what it built is kept; so does `rda close`. One estimated at over
30 minutes doesn't start: the command says how long it would take.

After SIGTERM the recovery passes go on too. A command that needs them
waits for them (one that comes in the middle of a pass, up to its
`--timeout` for its turn), and the first to answer after them prints
their notes. A cache's images stay once they are loaded; loading them
starts again.

## Annotations

Every write takes its target's exact name, makes one undo point, prints
the object after the change, and is on disk when it returns.

### rda lvar

| Command | Does |
|---|---|
| `lvar ls FUNC` | list the variables and arguments, as `dec` names them |
| `lvar rename FUNC VAR NAME` | rename one |
| `lvar retype FUNC VAR TYPE` | set its type |
| `lvar cmt FUNC VAR TEXT` | comment one, beside its declaration in `dec`; `''` removes the comment |

Rows are `name`, `type`, `size`, `location` (its register or stack
slot; `xmm0_8:rdi`, the registers of a structure passed in several),
`arg` (it is an argument), `index` (its place in Hex-Rays' list) and
`comment`.

VAR is a name as `dec` prints it, `aN` for the Nth argument whatever its
name, or where it lives (`x20@fffffe0008e2d7a4`, as `export` writes).
Renaming or retyping an argument changes the prototype, so callers see
it.

### rda cmt

| Command | Does |
|---|---|
| `cmt ls [PATTERN] [--all]` | list the comments added since rda opened the database; `--all`: IDA's too |
| `cmt set ADDR TEXT [--kind KIND]` | set a comment |
| `cmt rm ADDR [--kind KIND]` | remove the comments at ADDR, or those of one kind |

KIND is `line` (default), `repeatable`, `func` (the function's, at its
name or its start; it replaces the function's repeatable one too) or `dec` (in the decompiled
C, on the statement holding ADDR).

`cmt ls` rows are `address`, `loc`, `kind` and `text`.

### rda tag

Tags are words on addresses, to track work. `fn ls` rows carry them.

| Command | Does |
|---|---|
| `tag add ADDR TAG...` | add tags: `decoded`, `todo`, `hw.power` |
| `tag rm ADDR [TAG...]` | remove some, or all |
| `tag ls [TAG]` | list the tagged addresses: `address`, `loc`, `tags` |

### rda patch

| Command | Does |
|---|---|
| `patch bytes ADDR HEX` | write bytes |
| `patch nop ADDR [-n N]` | replace N instructions (default 1) with NOPs (x86, ARM, Thumb) |
| `patch asm ADDR INSN` | assemble INSN at ADDR, x86 or AArch64, by llvm-mc |
| `patch ls` | list the patched ranges |
| `patch rm ADDR [LEN]` | put back what the patch at ADDR replaced, or LEN bytes of it |
| `patch export FILE [--input FILE]` | write a copy of the input binary, or of `--input`, with the patches. A note names those over a relocation, which what links or loads the file writes over, and says when `--input` is not the file the database was made from |

Beside `address`, `loc` and `size`, rows have:

| Field | Meaning |
|---|---|
| `original`, `patched`, `file_offset` | in `patch ls`: the bytes before and after, and where they are in the input |
| `was`, `now` | in a write's reply: the bytes before and after |
| `code`, `padded` | in `patch asm`'s: the new instructions as `dis` prints them; how many bytes of NOPs fill an x86 instruction it cut short |

Code under a patch is read again, instruction by instruction; its
function, names and comments stay. Notes say what doesn't: how many bytes
that were code are no instruction now, a function whose start none can be
read from, a comment that is inside an instruction now.

`patch rm` leaves all as it was before the patch, but for what someone
changed since: the code and data around it, functions, their stack
variables, comments, how operands are shown, and what decompiling the new
code changed in the functions that call it. Patches may go in any order.
Only what Hex-Rays guesses it may word otherwise after (`int` for
`_DWORD *`): `rda undo` brings back that too.

`patch asm` takes instructions as `dis` prints them, with `;` or a new
line between. A branch's target is a name or an address (`BL _panic`,
`jz short loc_401230`). For what another file has, a call or a jump goes
to its stub; with none here, the error names its pointer.

- **AArch64:** arm64e's pointer authentication too (`PACIBSP`, `RETAB`,
  `BRAA`). `#N` as a target is an offset from the instruction. IDA's
  `#sym@PAGE` and `#sym@PAGEOFF` work. A literal pool (`LDR X0, =V`) is
  refused.
- **x86, of 32 and 64 bits:** a stack variable by its name in the
  function at ADDR (`[rbp+var_4]`), a variable as `dis` has it
  (`cs:counter`, `offset aHello`), an address as rda prints it
  (`mov edi, 00401174`). Other numbers are decimal, but for `0x10` and
  `10h`. `$` is the instruction's own address (`jmp $`). The size of
  memory must be clear: `mov dword ptr [rax], 1`. `db 90h` writes bytes.

### rda undo

Reverts the last write, rda's or the GUI's.

```text
rda undo [--redo] [-n N]
rda undo --list
```

| Option | Meaning |
|---|---|
| `-n N` | the last N writes (a batch's) |
| `--redo` | bring back what an undo reverted |
| `--list` | list rda's writes in this IDA process, newest first (`write`; `not_rda`: the GUI's) |

The history lives in the IDA process: a restarted one has none.

### rda export

Writes what was learned in the database as rda commands, which
[`rda batch`](#rda-batch) replays on a database of the same binary. The
[Guide](GUIDE.md#keep-your-work-across-rebuilds) says what goes in.

```text
rda export [--out FILE [--force]] [--for OTHER] [--fresh]
```

| Option | Meaning |
|---|---|
| `--out FILE` | the file to write, rather than stdout |
| `--force` | write FILE although it holds settings the database lacks, or is another binary's export |
| `--for OTHER` | the commands for OTHER, [another build](#another-build)'s database |
| `--fresh` | compare with a fresh analysis of the input, kept as the baseline (as long as an open): for one that is missing or came late. An `.i64` opened where it is has no input to analyse |

What you changed that no command makes is named in a note (an operand's
form, a byte changed by `rda py`, a number's format in the C). Only this
database has it, so `rda rm` and `rda prune` keep it.

A type that is deleted while others have it is `void *` there, or
`_UNKNOWN` where no pointer is. A note names the lines, and the variables
and data that get none, as it is their own type that is deleted.

#### Another build

`--for OTHER` moves each setting through [`diff prog`](#diff-prog)'s
matches:

- A setting on a function's entry (its name, prototype, comment, tags)
  goes to its match's. A name goes only where the function there has no
  symbol of its own, or the one yours replaced here.
- A setting inside a function goes to the same offset, when the code is
  the same with addresses masked.
- Left out, and counted in the header and the note: settings in a
  function that changed or matched with confidence < 0.5, in data,
  patches, and functions made or removed. Types go as they are.

## Tools

### rda diff

| Command | Does |
|---|---|
| `diff images [IMAGE] --vs OTHER` | list the kexts another kernelcache changed, or the functions of one it did |
| `diff prog --vs OTHER` | match every function with OTHER's |
| `diff addr ADDR... --vs OTHER` | find where addresses here are in OTHER, another build |
| `diff fn FUNC [FUNC_B] [--vs OTHER]` | show a unified diff of two functions' C |
| `diff data ADDR LEN [--vs OTHER] [--vs-addr ADDR] [--as ptr]` | list the byte runs that differ between two ranges |

In every row, `changed` means the code differs with addresses masked,
and `numbers` that it differs only in numbers it moves into registers,
most often a source line's. `only` is `this` or `other`: one side has it
alone.

#### diff images

`rda diff images --vs NEW -d OLD` compares two kernelcaches image by image,
with no IDA. A file, an alias or a database names each side. A row per
image that differs, the most changed first:

| Field | Meaning |
|---|---|
| `image`, `functions`, `only` | its bundle id, and how many functions it has |
| `changed`, `numbers` | functions whose code changed or what they call; those that differ in numbers alone |
| `only_here`, `only_there` | functions one side has alone |

`diff images IMAGE --vs OTHER` lists that image's functions that differ:

| Field | Meaning |
|---|---|
| `name`, `address`, `size`, `only` | the function here |
| `other`, `other_address` | its name there, when it is another, and where |
| `similarity` | the share of their instructions both have |
| `confidence` | how sure the match is, 0.5 to 1, when neither a symbol nor the code itself says it |
| `changed` | `code`; `calls` (the same instructions, calling another function); `numbers` |
| `numbers` | the numbers that changed, `2504 -> 2512` |

Functions are matched as `diff prog` does it, from what the files hold. One
with no match surer than 0.5 is `only` its side's. Data (strings, tables, a
vtable's slots) isn't compared: an image left out has the same code. To read a change, open the kext out of both
kernelcaches, then `diff fn F --vs OTHER`.

#### diff prog

Matches every function with OTHER's, by the symbols both have and by the
code: its instructions with addresses masked, the functions and the data
it refers to, who calls it, its slot in a vtable, its place among its
neighbours.

| Field | Meaning |
|---|---|
| `name`, `address`, `other`, `other_address` | the function here, and its match |
| `changed`, `numbers`, `only` | as above |
| `similarity` | the share of their instructions both have, addresses masked |
| `confidence` | how sure the match is: under 0.5, check it |
| `step` | what matched it most: `symbol`, `code`, `calls`, `slot`, `table`, `order` or `similar` |
| `renamed` | both have a symbol, and not the same one: a rename, or a wrong match |
| `import` | an import one side has alone |

- Rows are sorted unmatched, then changed, least alike first.
- Of two caches' databases, only the images they were opened for are
  matched. `-f 'image = X'` matches another, `-f "image ~ ''"` every one
  (5 minutes for two of 35,000 functions; one kext takes 30 s).
- What the code refers to isn't compared: a text or a floating-point
  number that changed leaves its functions the same.
- The matches are kept until either database changes, so the next `diff
  prog`, `diff addr` or `export --for` on the pair answers at once.

#### diff addr

Prints a row for each [target](SYNTAX.md#targets), in order; `-` reads
one a line from stdin. Between two caches' databases, an address outside
the images they were opened for makes it match every image, which takes
minutes.

| Field | Meaning |
|---|---|
| `address`, `loc`, `input` | the address here; what was asked, when it isn't the address |
| `other_address`, `other` | where it is in OTHER, and what is there |
| `how` | how it was found; none: it wasn't, or with confidence < 0.5 |
| `changed`, `numbers` | read the function again, unless in `numbers` alone |
| `similarity`, `confidence`, `renamed` | the function's match, as `diff prog` has it |

| `how` | The address is |
|---|---|
| `match` | a function: its match's entry |
| `slot` | a virtual method: the one in its slot of its class's vtable |
| `insn` | an instruction, and the one there it matches |
| `near` | one with no match: as far past the nearest one before it that has |
| `name` | a global, a label or an import: the same symbol's |
| `refs` | data with no symbol: what the matched code refers to in its place |

#### diff fn

Without FUNC_B, FUNC is compared with OTHER's function of the same name.

| Option | Meaning |
|---|---|
| `--normalize` | mask what differs between builds of the same code: names made from addresses, address-sized constants, `v12` variables, stack comments |
| `-U N`, `--unified N` | lines of context (default 3) |
| `--stat` | only the `similarity`, and the lines `added` and `removed` |
| `--depth N` | the functions it calls too, N calls deep, paired by name: a row per function whose C differs, compared as with `--normalize`; not with `--stat` or `-U` |

`--depth` rows are `name`, `depth`, `status` (`changed`, `only here`,
`only there`, or where Hex-Rays gives none `no C here`, `no C there` or
`no C`, on neither side), `similarity`, `added` and `removed`.

#### diff data

Compares LEN bytes at ADDR with those at `--vs-addr` (default ADDR), in
`--vs OTHER` or else this database. Rows are `offset`, `address`,
`size`, `bytes` and `other_bytes` (`other_address` when the sides
differ).

`--as ptr` compares pointers by their targets' names (rows: `offset`,
`address`, `target`, `other_address`, `other_target`), so an inserted
method shows as the slots after it shifting, and nothing else.

### rda py

Runs Python in the database's IDA process.

```text
rda py ['CODE' | -F FILE | -] [-- ARGS]
```

| Option | Meaning |
|---|---|
| `-F FILE`, `--file FILE` | run a file; also `NAME` or `NAME.py` in the workspace's script directory (the `scripts_dir` [setting](USAGE.md#settings)), which code imports from too |
| `-`, or nothing | the code is on stdin |
| `-- ARGS` | words for the code: `args`, and `sys.argv[1:]` |

- **The last line's value is the answer**: a list of dicts prints as
  rows (the [list options](SYNTAX.md#list-options) apply), a dict as one
  object, anything else as text. `print()` goes to stdout before it.
- **An error names the code's line**, and a name that isn't there gets
  those near it, with what they take (`tip: ida_funcs.get_func(ea: ea_t)
  -> func_t *`).
- **It runs in the folder you call it from**: relative paths are from there.
- Changes stay in IDA until `rda save`, or the process's exit.

```sh
rda py '[row({"name": qualified(f), "size": ida_funcs.calc_func_size_ea(f)}) for f in functions()]' --sort -size --limit 5
rda py -F script.py -- arg1 arg2
```

#### Python

In scope are `idc`, `idautils`, `idaapi`, the `ida_*` modules, and rda's
helpers:

| Helper | Returns |
|---|---|
| `resolve(t)` | a [target](SYNTAX.md#targets)'s address (an address as it is) |
| `func(t)` | the entry of the function holding it (`t` a target or an address) |
| `loc(ea)` | `'name+0xoff'` |
| `qualified(ea)` | the name as rda prints it |
| `addr(ea)`, `hx(v)` | `'fffffe0007c4e0b0'`, `'0x10'` |
| `row(d)` | `d` without its empty fields |
| `functions()`, `segments()` | entry points, segments |
| `args` | the words after `--` |
| `rda` | rda's modules (`rda.names.demangle(s)`, …) |
| `rda.cxx.current()` | the C++ model: `.vtables` (`.cls`, `.start`, `.entries`), `.sites` (virtual calls: `.call`, `.slot`, `.disc`), `.name(site)`, `.targets(site, decl)` |

### rda batch

Runs commands, one a line, from a file or stdin.

```text
rda batch [FILE | -] [--keep-going]
```

- A line may leave out the leading `rda`. `#` at the start of a word
  starts a comment. A line's own global options win over the batch's.
- Each output comes under a `# LINE` header.
- The IDA processes are held for the whole batch.
- A failing line stops it. `--keep-going` runs the rest and lists the
  failed lines at the end.

## Setup

### rda cfg

| Command | Does |
|---|---|
| `cfg ls`, or `cfg` | list every [setting](USAGE.md#settings): `key`, `value`, `source`, `doc` |
| `cfg get KEY` | print one setting's value |
| `cfg set KEY VALUE [--local]` | set it in the global config file; `--local`: in the workspace's |
| `cfg unset KEY [--local]` | remove it, or a line rda has no setting for |

### rda doctor

Checks rda (its version, other copies on `PATH`), IDA, ida-nexus and its
protocol, the IDA processes, rda's directories, the GUI plugin, and what
`patch asm` needs (`llvm-mc`). Rows are `check`, `ok`
and `detail`, which says what to fix for a `FAIL`; `-` is something
optional that is missing.

### rda gui

`gui install` puts rda's plugin in IDA's user directory (`$IDAUSR`, else
`~/.idapro`); `gui uninstall` removes it ([Usage](USAGE.md#idas-gui)).

### rda help

`rda --help` lists the commands by group, `rda help COMMAND` (or `rda
COMMAND --help`) shows one, and `rda help
targets|filter|formats|py|workspace` the syntax. `rda --version` is the
version.

