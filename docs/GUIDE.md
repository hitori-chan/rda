# Guide

Reverse engineering with rda, by task: which command answers a question,
and what its answer can't see. [Commands](COMMANDS.md) lists every
option and field, [Syntax](SYNTAX.md) the forms of a target or a filter,
and [Usage](USAGE.md) covers databases, IDA processes and long commands.

Most examples are from a macOS kernel extension for arm64e (a kext,
`AGXG15C`) and a stripped AArch64 firmware. Their output is what a pipe
gets; on a terminal, lists are tables.

- **Start**: [which command](#which-command), [how rda
  answers](#how-rda-answers), [a new binary](#get-started-on-a-binary)
- **Read**: [a function](#read-a-function), [fold
  rules](#fold-inlined-idioms), [who calls
  it](#find-who-calls-a-function), [virtual calls](#find-virtual-calls)
- **By language**: [C++ classes](#work-with-c-classes),
  [Objective-C](#read-an-objective-c-program), [Go](#read-a-go-program)
- **Find**: [external methods and system
  calls](#find-external-methods-system-calls-and-mig-routines), [calls
  from other images](#find-calls-from-other-images), [memory
  accesses](#find-what-reads-and-writes-memory), [code and
  data](#search-code-and-data), [call
  arguments](#collect-the-arguments-a-function-is-called-with)
- **Work**: [names and types](#record-what-you-learn), [an
  export](#keep-your-work-across-rebuilds), [builds
  compared](#compare-two-builds), [patches](#patch-a-binary),
  [scripts](#script-with-python)
- **Look up**: [common mistakes](#common-mistakes), [quick
  reference](#quick-reference)

## Which command

`F` is a function and `ADDR` an address: a name or a hex address
([every form](SYNTAX.md#targets)).

| To find | Run |
|---|---|
| what is at an address | [`addr ADDR`](COMMANDS.md#rda-addr) |
| what a function does | [`dec F`, `dis F`](#read-a-function) |
| who calls a function, and what it calls | [`find calls F`, `cg callers F`, `cg callees F`](#find-who-calls-a-function) |
| who sends a selector | [`find calls sel:`](#read-an-objective-c-program) |
| a class's vtable, methods, members | [`class get`, `class slots`, `class fields`](#work-with-c-classes) |
| who reads or writes a member | [`xref to STRUCT.member`](#a-structures-member) |
| who reaches memory through a pointer | [`xref to '*(g + 0x7a8)'`](#memory-through-a-global-pointer), [`xref to '*($p + 0x280)'`](#an-offset-from-any-pointer) |
| what a function writes, in order | [`fn mem F --depth 2`](#a-functions-accesses) |
| the arguments of every call | [`find calls F --args`](#collect-the-arguments-a-function-is-called-with) |
| a constant, string, instruction or line of C | [`find const`, `find str`, `find insn`, `find c`](#search-code-and-data) |
| typed values in memory | [`mem read ADDR --as TYPE -n N`](COMMANDS.md#rda-mem) |
| what changed between builds | [`diff images`, `diff prog`, `diff fn`, `diff data`](#compare-two-builds) |

To set a name, type or comment: [`sym rename`, `type apply`, `cmt set`,
`tag add`](#record-what-you-learn).

## How rda answers

- **stdout has the answer.** In a pipe, a list has every row, one a
  line: address, name, (size) and value bare, the rest `key=value`;
  `no results` when there are none. `-o jsonl` suits a program that
  parses ([the formats](SYNTAX.md#output-formats)).
- **stderr has what qualifies it**: `[rda] …` notes (a guess, a list
  cut, code the C leaves out), and `error: …` with a `tip:` line for
  each way on. Keep it (`2>&1`) when another program reads the answer.
- **Rows name places as `loc`**, `name+0x2c`, which every command takes
  as an argument.
- **The exit code** is 0 for an answer, an empty one too ([the
  others](SYNTAX.md#exit-codes)).

### Narrow and combine answers

Every command that prints rows takes the same [list
options](SYNTAX.md#list-options), and commands feed each other:

| To | Run |
|---|---|
| keep some rows | `-f 'size > 4000 AND name ~ init'` ([filters](SYNTAX.md#filters)) |
| keep some columns | `--fields address,name` |
| see a list's top | `--sort -size --limit 10` |
| count | `--count` |
| get one column, bare | `--fields name -o ids` |
| describe many addresses | `rda addr A B C` |
| write many functions' C | `rda fn ls X \| rda dec - --out c/` |
| run many commands, one a line | `rda batch FILE` |

## Get started on a binary

```sh
rda open kext.macho                  # IDA's analysis and rda's recovery passes, once
rda open kc.km --kext AGXG15C        # or from a kernelcache: the kernel, the kext, its libraries
```

The first database opened in a directory is what commands there use.
`-d NAME` picks another for one command ([The
workspace](USAGE.md#the-workspace)). Then look around:

```sh
rda info                             # format, processor, counts, what the passes did
rda fn ls firmware --fields address,name,size
rda fn ls -f 'size > 4000' --sort -size --limit 10
rda class ls Firmware
rda str ls timeout --refs            # strings, and where each is used
rda mem map                          # segments
```

```console
$ rda fn ls firmware --fields address,name,size --limit 3
fffffe0008e302f4  AGXAccelerator::setupFirmwareMapper  (8)
fffffe0008e30338  AGXAccelerator::postBootFirmware  (8)
fffffe0008e305cc  AGXAccelerator::populateInitSequenceFirmware  (8)
```

### A Linux kernel module

A module's functions and structures have their types if rda has the
kernel it was built for. It finds the running kernel and the installed
ones; name any other with `--btf`:

```sh
rda open dm-mod.ko                   # of a kernel on this machine
rda open dm-mod.ko --btf vmlinux     # of another: that very build
rda type get mapped_device
```

A kernel says its own types while it runs: copy its
`/sys/kernel/btf/vmlinux` if there is no `vmlinux`. Unpack a compressed
module (`.ko.zst`, `.ko.xz`) first: `rda open` names the command.

### Code IDA missed or misread

**Code no function holds** can't be decompiled; `dec` says so and gives
the `rda fn create` that makes a function. The [recovery
passes](USAGE.md#the-first-open) make most of them. To make the rest:

```sh
rda fn gaps -f 'NOT padding'                      # code no function holds
rda fn gaps -f 'NOT padding' | rda fn create -    # a function of each
```

**A function holding others' entries.** IDA sometimes runs a function
into the next ones. `rda open` splits them. For one made since, `fn get`
and `dec` say so and give the commands that repair it.

**A raw image** is in no format IDA knows, so tell it the processor and
the address (IDA finds both itself for most Cortex-M images):

```sh
rda open fw.bin --processor mipsb --base 0x80001000
rda fn create 0x80001000             # where code starts, if IDA found none
```

One wrapped in an ELF declares no memory past its bytes. `rda open` maps
what the code reaches there. For an address no segment maps, `xref to` still
lists the references IDA read from the code, with a note.

## Read a function

```sh
rda dis F                             # a function: all of it
rda dis F -n 20                       # its first 20 instructions
rda dis ADDR -C 5                     # 5 on each side, > marking it
rda dec F                             # its C, the fold rules applied
rda dec F --lines 120:180             # lines 120 to 180, numbered
rda dec F --grep 'timeout|retry' -C 2 # the matching lines, 2 around each
rda dec --at fffffe0008e852fc         # the statement holding an address
rda dec F --case 0x40                 # one case of a switch, and the labels it jumps to
rda dec F G H --out c/                # one file per function: c/F.c, c/G.c, c/H.c
rda dec F --mba                       # obfuscated arithmetic made plain (gooMBA)
```

`dec` prints Hex-Rays' C as plain text, for grep and diff: constants in
hex, a call and its arguments on one line up to 200 columns, `this`
typed as the method's class. `dis` comments each call with what it
reaches, a virtual call too.

**When Hex-Rays fails**, the error says why and where:

- "call analysis failed": a call doesn't fit its callee's prototype,
  typically a variadic logger's. The tip names the callee and the `type
  apply` that fixes it.
- `decompile_timeout`: `--timeout 300` gives it more time
  ([Timeouts](USAGE.md#timeouts)).

**Obfuscated arithmetic**, such as `(x ^ y) + 2 * (x & y)` for `x + y`:
`--mba` rewrites it with IDA's gooMBA ([an
example](COMMANDS.md#mixed-boolean-arithmetic)). It can make ordinary
code read worse, so use it on the functions that need it; `find c '& ~'`
finds candidates.

## Fold inlined idioms

Code a compiler inlined everywhere (a spinlock, an interrupt mask, the
current thread's lookup) can print as one line. Add a `[[fold]]` rule to
the workspace's `.rda.toml`, or to `~/.config/rda/config.toml` for every
workspace:

```toml
[[fold]]
name = "rtk_lock"
match = """
$a = $l & 3;
$b = $a;
atomic_compare_exchange_strong_explicit($_, $_, $a | $_, memory_order_relaxed, memory_order_relaxed);
if ( $b != $a ) $_;
"""
replace = "rtk_lock(&$l);"
db = "fw*"
```

| Key | Is |
|---|---|
| `name` | the rule's name, for the count in the C's header |
| `match` | whole lines of C as `dec` prints them; spacing and line breaks don't matter |
| `replace` | the line to print instead; empty, the lines are left out |
| `db` | the aliases it is for, a glob or a list of them; without it, all |

| In `match` | Matches |
|---|---|
| `$name` | an expression, the same one each time it recurs |
| `$_` | any expression |
| `...` | any statements |

A folded line keeps its number in the whole C, and `--grep` searches the
lines it stands for too. `dec --raw` prints every line.

## Find who calls a function

```sh
rda find calls F                      # its call sites: direct, tail jumps, virtual
rda xref to F                         # the same, and data references
rda cg callers F --depth 3 -o tree    # the chains above it
rda cg callees F --depth 2
rda xref from F                       # what F refers to, instruction by instruction
```

[Virtual calls](#find-virtual-calls) and [Objective-C
messages](#read-an-objective-c-program) count as calls. A note says when an
answer can't see something: a vtable holds a function no call here
reaches ([its callers may be in another
image](#find-calls-from-other-images)), or data refers to it.

## Find virtual calls

On AArch64 and x86-64, the commands above list a method's virtual calls
too:

```console
$ rda find calls AGXFirmware::bootFirmware
[rda] 20 calls through the same slot left out: their PAC discriminator names another method
from=fffffe0008e2d88c  loc=AGXAccelerator::systemDidWake+0x144  kind=call  slot=0x190  disc=0xb2c6  method=AGXFirmware::bootFirmware
from=fffffe0008e4019c  loc=AGXAccelerator::createHardwareMappingsAndBootFirmware+0x764  kind=call  slot=0x190  disc=0xb2c6  method=AGXFirmware::bootFirmware
```

On arm64e a virtual call authenticates the method pointer with its PAC
discriminator, a hash of the method's name as first declared. So rda
names the method, and leaves out the calls through the same slot that
name another.

| A row with | The call |
|---|---|
| `maybe` | No discriminator settles it: it has none, or one no method or vtable slot here explains. |
| neither `method` nor `maybe` | No name matches the discriminator, but vtable slots here are signed with it (a stripped method, a template base's), and the call reaches what they hold. |
| `targets=N` | It may reach more than 16 functions (`OSObject::release` in a kernelcache), or the method is another image's. `rda fn ls ::release` lists the implementations. |
| `vtable` | A qualified call (`super::free()`). |

`find calls` and `xref to` also take a pure virtual method, which no
function holds, and a [vtable slot](#work-with-c-classes)
(`rda xref to AGXFirmware::vtable+0x1a0`).

## Work with C++ classes

Classes come from vtable symbols, IOKit's OSMetaClass registrations, and
RTTI, GCC's and Microsoft's (in a stripped binary too).

```sh
rda class ls Firmware                             # class, bases, size, vtable, slots
rda class get AGXArmFirmware                      # and metaclass, derived classes, its type
rda class slots AGXArmFirmware                    # its vtable, slot by slot
rda class slots Foo -f 'target ^ Foo::'           # the slots Foo fills itself
rda class fields RTBuddy -f 'writes > 0'          # every this+offset its methods write
```

```console
$ rda class get AGXArmFirmware
class      AGXArmFirmware
bases      AGXFirmware
size       7768
vtable     fffffe0007c46738
slots      314
metaclass  fffffe0007c47190
derived    AGXArmFirmwareChinookCommon
type       AGXArmFirmware
```

**Slots** count from the vtable's address point, where an object's
vtable pointer points. The symbol `Class::vtable` is two words earlier
(offset to top, typeinfo), so on a 64-bit binary slot `0x190` is
`Class::vtable+0x1a0`, the form `loc` prints and commands take.

**Members.** Each class has a structure as big as its objects, derived
from its base's (an abstract class with no vtable here has one of its
own), and each method's `this` is its class. A member you set shows in
every method of the class and of the classes deriving from it:

```sh
rda type field AGXAccelerator 0x550 fw 'AGXFirmware *'
rda dec AGXAccelerator::systemDidWake       # this->fw->bootFirmware(this->fw)
```

**Bases without a vtable** (an abstract C++ class nothing registers) are
classes too, known by the methods derived vtables hold. You can even
name a base the database shows no trace of, if a vtable holds an `m`:
`rda xref to IFoo::m` lists the calls whose discriminator is
`IFoo::m`'s. A match by chance is one in 65,536.

> [!NOTE]
> Mangled names don't say static, so a static method gets a `this` too:
> `rda type apply F 'int f(void *)'` gives it its own prototype.

### Name a stripped image's vtables

A firmware without symbols or RTTI has no classes. Name a table, and rda
reads it:

```sh
rda sym rename 629e90 DCPPipe::vtable    # the table's start; objects' vptr holds 629ea0
rda class slots DCPPipe
rda xref to DCPPipe::vtable+0x888 -f 'kind = call'   # every call through slot 0x878
```

Give the table's start, two words before the address point; rda refuses
the address point and names the start. Without PAC, every call it finds
is `maybe`.

## Read an Objective-C program

A method is named `-[Class selector]`, or `+[Class selector]` when it is
the class's own. Quote the name: brackets are the shell's too.

```sh
rda fn ls BiometricKitXPCServer                # its methods, and those of classes named like it
rda dec '-[BiometricKitXPCServer saveCatacomb]'
rda find calls saveCatacombForComponents:      # who sends a selector
rda find calls '-[BiometricKitXPCServer saveCatacomb]'
rda cg callers '-[BiometricKitXPCServer saveCatacomb]' --depth 3 -o tree   # the senders' senders
```

A message names a selector, and the receiver picks the class whose method
runs, at run time. So a method's callers are its selector's sends,
whatever the receiver, also when the database lacks the class:

```console
$ rda find calls saveCatacomb
from=10001b72c  loc=-[BiometricKitXPCServerMesa enrollResult:withTimestamp:]+0xe0  kind=call  selector=saveCatacomb  send=stub
from=10002243c  loc=-[BiometricKitXPCServerMesa saveCatacomb]+0x40  kind=call  selector=saveCatacomb  send=super
```

`send` is `stub` (a selector stub, `_objc_msgSend$saveCatacomb`),
`msgSend` (`objc_msgSend` itself) or `super` (`[super saveCatacomb]`). A
send through a variable selector (`performSelector:`) isn't listed.

## Read a Go program

IDA's golang plugin names a Go binary's functions and types, stripped or
not. rda adds:

- **Parameters.** Hex-Rays guesses up to 16, and a wrong guess spreads
  from callee to caller. A function with a stack check, and its
  arguments and results in registers (Go 1.17 on for x86-64, 1.18 for
  arm64), gets exactly its own, and so do its calls. Any other's stay a
  guess, cut to the words Go's tables give it. The return type is always
  a guess.
- **Receivers.** A method `pkg.(*T).m` takes a `*pkg.T`, so its members
  read by name (`a1->mu.readerSem`).
- **Go's own code folded**: stack checks, and on arm64 the loops atomic
  operations fall back to. The header counts them; `--raw` shows them.
- **Struct tags** (`json:"id"`) as the members' comments, and
  **durations** after the numbers that read as one.
- **References**: `xref to` and `find calls` leave out those Go's tables
  make to every function, with a note; `xref to F --all` shows them.

```console
$ rda dec 'main.(*Client).Sleep'
// main.(*Client).Sleep @ 1000862f0 (folded: 1 go_stack_check, 2 go_atomic; --raw shows every line)
__int64 __golang `main.(*Client).Sleep`(`*main.Client` a1, __int64 a2)
{
…
  return time.Sleep(sleep + 0x3B9ACA00 /* 1s */ * a2);
}

$ rda type get main.Hello
struct main.Hello
{
  /* 0x0 */ string ID; ///< json:"id"
  /* 0x10 */ uint64 Session; ///< json:"user,omitempty"
  /* 0x18 */ string Path; ///< json:"work_dir" xml:"path"
  /* 0x28 */ signed __int64 Plain;
};
```

## Find external methods, system calls and MIG routines

`rda open` reads the tables that dispatch them, and names or comments
what they point at:

- **External methods**: the tables a user client's `externalMethod`
  hands IOKit. A handler without a name gets one from its selector
  (`AGXDeviceUserClient::externalMethod_263`), and its comment has the
  selector and what it checks. A selector checked some other way
  (RTBuddy's bounded pointers) gets nothing.
- **System calls**: a kernel's BSD system calls and mach traps get the
  names it keeps.
- **MIG routines** get a comment with their message ID, since a kernel
  keeps no MIG names.

```sh
rda cmt ls --all -f "text ~ 'external method'" --fields address,text   # every handler: selector, checks
rda fn get _read --fields comment                           # BSD system call 3, read (the table at …)
rda cmt ls --all -f "text ~ 'MIG routine 2865 '"            # IOKit's io_connect_method, by its ID
```

## Find calls from other images

A driver's override is often called only by its family, through a vtable
slot of the family's class. `xref to M --in OTHER` lists the references
to M in another kext's database, or in every image of a kernelcache's:

```sh
rda -d AppleMobileDispT603C-DCP xref to IOMobileFramebufferAP::get_current_absolute_time \
    --in IOMobileGraphicsFamily-DCP        # the family's calls of IOMobileFramebuffer's method
```

- A virtual call counts when it goes through one of the method's slots
  with the discriminator of one of its declarations, in a class its
  class may derive from. Without a discriminator (not arm64e) a slot
  says nothing across images.
- A direct call counts where OTHER calls the address, holds the same
  code, or imports the name.
- Notes say what was left out, and why.

**A kext taken out of a kernelcache**, as a file of its own, calls the
kernel through stubs, which rda names `ext_…`. `rda -d KEXT sym copy KC`
gives them the kernel's names, from the kernelcache file or its
database, so the C reads `IOLog(…)`.

## Find what reads and writes memory

IDA keeps references to globals only. rda finds the rest in the
decompiled C or in the instructions:

| You know | Target | Read from |
|---|---|---|
| [a structure's member](#a-structures-member) | `AGXAccelerator.fw` | the C of the functions that may touch it |
| [a function](#a-functions-accesses), for all it accesses | `rda fn mem F` | its C |
| [a member of what a global points at](#memory-through-a-global-pointer) | `'*(g_pb_block + 0x7a8)'` | the C of the functions using the global |
| [a member of every record in a table](#tables-of-records) | `'g_tbl[0x2D*$k + 0x50]'` | the instructions |
| [an offset from any pointer](#an-offset-from-any-pointer) | `'*($p + 0x280)'` | every function's instructions |

The first query of a kind reads its functions, with a progress line (20
to 40 s for a member or a global). Later ones take milliseconds, until
the code or a type changes.

### A structure's member

```sh
rda type field AGXAccelerator 0x550 fw 'AGXFirmware *'
rda xref to AGXAccelerator.fw -f 'kind = write'
```

rda decompiles the functions with an instruction holding the member's
offset, and those taking a pointer to the structure. A member at offset
0 is looked for in the second kind only. An access through a structure
that holds this one (`d->in[i].c`, for `cell.c`) has another offset:
`rda xref to dev.in` finds it.

### A function's accesses

```sh
rda fn mem F -f 'base = this AND kind = store' --sort offset
rda fn mem F -f 'base = this AND offset = 0x15e0 AND kind = load' --fields line,use
rda fn mem AppleT6031PMGR::quiesceHW --depth 2 -f 'kind = store' --fields function,depth,expr,value,cond
rda fn mem F --depth 1 --via AppleA7IOP::_reg           # each call of an accessor, with its arguments
```

`--depth` follows the functions it calls, in order, and shows what each
call passes in place of their parameters: how a driver writes its
hardware through helpers. `cond` says what an access runs under; a call
in a loop's condition is a poll. Bases are traced through casts and
pointer arithmetic, so aliased pointers into one object show the same
base ([the fields](COMMANDS.md#memory-accesses)).

### Memory through a global pointer

A firmware reaches its blocks through untyped pointers. Give `xref to`
the access as `dec` prints it; casts don't matter, and offsets are
bytes:

```sh
rda xref to '*(g_pb_block + 0x7a8)'                         # a member of the block g_pb_block points at
rda xref to '*(*(g_dev + 0x10) + 4)' -f 'kind = write'      # through a pointer in it
rda xref to 'g_table[3]'                                    # an element, by the global's type
```

Only the functions referring to the root global are read, and a pointer
passed to another function is not followed.

### Tables of records

Code reaches a record by adding the index times a record's size to the
table's base, and IDA refers to the base only. `xref to` a data address
lists those accesses too:

```sh
rda xref to fffffc00000c3750                             # what reaches it, k the index
rda xref to fffffc00000c3750 --all -f 'k > 64'           # the far ones the note counts
rda xref to 'qword_FFFFFC00000C3368[0x2D*$k + 0x50]'     # that member of every record
```

An index may belong to another table, so rda lists what is likely, by
where the access starts, and a note counts the rest ([the
rules](COMMANDS.md#computed-accesses)). A type you apply bounds a table,
whatever the index:

```sh
rda type apply unk_FFFFFC00000C1C80 'unsigned char[64][72]'  # a loop's 64 records
```

An access through a pointer the function was given is not here but under
[an offset](#an-offset-from-any-pointer).

To read the records themselves, give their layout inline; nothing is
stored:

```sh
rda mem read qword_FFFFFC00000C3368 --as 'struct { u32 id; u32 flags; char name[32]; void *handler; }' -n 64 -f 'handler EXISTS'
```

### An offset from any pointer

`'*($p + 0x280)'` is +0x280 from a pointer the code got without naming a
global: an argument, a value it loaded, a call's result.

```sh
rda xref to '*($p + 0x280)' -f 'kind = write'
rda xref to '*($p + 0x678)' -f 'image = com.apple.AGXG15C'   # a kernelcache: one image
```

Every function's instructions are read once, until the code changes, and
kept on disk: AArch64's by rda, a kext's in about 5 s; any other
processor's as Hex-Rays' microcode, 10 to 20 ms a function. A processor
Hex-Rays doesn't decompile is refused, and a note names the functions it
can't read. An access that covers the offset counts (an `STP` at +0x278).
Notes count those that reach it only through an index, by a memset from a
lower offset, or through a signed pointer (arm64e's virtual calls read
their slots so); `--all` lists them.

## Search code and data

```sh
rda find const 0x550 -f 'kind = displacement'   # every [Xn,#0x550]: who touches a member at 0x550
rda find const 0x4750555f53570000 --halves      # each 32-bit half on its own
rda find const 0x41313235 -f 'kind = case'      # the switch with that case, and its code (to)
rda find insn 'msr ttbr0_el1'
rda find insn --regex 'mov +x[0-9]+, #0x[0-9a-f]{1,4}0{12}$'   # every value built shifted 48 bits
rda find sysreg S3_6_C15_C1_5 --write           # a system register's writes, whatever IDA names it
rda find str 'GPU firmware' --refs
rda find bytes '1f 20 03 d5 ?? ?? ?? 94'
rda find c 'g_state + 0x48) = '                 # every function's C: who sets the state
rda find c --regex 'g_state \+ 0x48\) = [12];'  # to 1 or 2
```

`find const`, `find insn` and `find c` index the code on first use, with
a progress line, then answer in milliseconds:

| Code | `find const`, `find insn` | `find c` |
|---|---|---|
| a kext | a few seconds | a minute |
| a whole kernelcache | half a minute | hours: name an image |
| a 100 MB dylib | two minutes | |

- **Narrow a scan** with `-f 'image = X'` or `'image ~ X'` in a cache's
  database, `-f 'function ~ X'` anywhere, and `-f 'kind = data'` for
  `find const`: what the filter leaves out isn't read.
- **`find c` searches the images a database was opened for**, not the
  kernel or libobjc beside them. A note names the functions Hex-Rays
  can't decompile, and the `type apply` that may bring them back.
- **Out of time**, a search goes on in the background, unless it would
  take over 30 minutes; the same command answers once it is done
  ([Timeouts](USAGE.md#timeouts)).

> [!IMPORTANT]
> A `find c` pattern holding a byte offset (`+ 0x678)`) misses the C
> that prints it scaled by the pointer's type or as a member's name. A
> note names the command that reads the instructions instead: `rda xref
> to '*($p + 0x678)'`.

## Collect the arguments a function is called with

```sh
rda find calls trace --args                           # arg0 (the first), arg1, … of each call
rda find calls trace --args -f 'arg0 = 0x2b'          # the calls passing 0x2b first
rda find calls trace --args --fields loc,arg0 --sort arg0 --limit 0   # an event table
rda find calls trace --args -f 'function ~ Executor'  # only those functions decompiled
```

| The call passes | The argument |
|---|---|
| a constant | its value (`0x2b`, `-0x1`) |
| a string | the string as the C prints it (`"door"`) |
| one of several constants | their list (`["0x904","0x905"]`), which `-f 'arg0 = 0x905'` matches |
| a parameter of the calling function | its name (`a1`): `rda find calls THAT_FUNCTION --args` has what its callers pass |
| anything else | the expression (`3 * a1 + 1`), cut at 120 characters |

The first query decompiles the calling functions (about a minute for 76
of them), later ones answer at once. A call Hex-Rays can't show gets the
constants IDA's register tracker finds, with a note.

## Record what you learn

```sh
rda sym rename sub_FFFFFE0008E2D748 AGXFoo::wake
rda type create 'struct fw_ring { int head; int tail; void *buf; };'
rda type apply F 'int (AGXFoo *this, int n)'
rda lvar rename F v12 ring
rda lvar retype F this 'Foo *'               # the receiver alone; callers see the prototype
rda lvar cmt F ring 'the firmware writes tail'   # beside its declaration
rda cmt set F+0x40 'waits for the ack' --kind dec
rda undo                                     # take the last one back
```

Each write prints the object as it is after the change, and is one step
of undo ([Annotations](COMMANDS.md#annotations)).

**Track your work** with tags, one word each:

```sh
rda tag add F decoded
rda fn ls -f 'NOT tags' --sort -size          # what is left, biggest first
```

**Name a snapshot's globals.** A function copying a block's members to
globals names them in one pipe:

```sh
rda fn mem AGFA_ConfigSnapshot -f 'base = g_pb_block AND to =~ ^(byte|word|dword|qword)_' \
    --fields to,offset -o tsv | awk 'NR > 1 { print "sym rename", $1, "g_pb_" substr($2, 3) }' | rda batch
rda undo -n 40                        # the 40 renames, taken back
```

**Name functions from their log strings**, where an abort message
carries its function's name. A name found in several functions is an
inlined helper's, and is left out:

```sh
rda find calls RTK_abort --args -f 'arg0 =~ ^"%s' --fields function,arg1 -o tsv \
  | awk -F'\t' 'NR > 1 && !seen[$0]++ { f[NR] = $1; v[NR] = $2; n[$1]++; m[$2]++ }
      END { for (i in f) if (f[i] ~ /^sub_/ && n[f[i]] == 1 && m[v[i]] == 1)
              print "sym rename", f[i], v[i] }' | tr -d '"' | rda batch --keep-going
```

## Keep your work across rebuilds

A database lives in rda's store, outside any repository. `rda export`
writes what you learned in it as rda commands. `rda batch` replays them
on a new database, of the same binary or of another build:

```mermaid
flowchart LR
    DB[("the database<br>you worked in")] -->|rda export| N["agx.rda:<br>your work"]
    N -->|rda batch| F[("the same binary,<br>analysed again")]
    DB -->|rda export --for next| M["next.rda:<br>for that build"]
    M -->|rda batch| X[("another build,<br>next")]
```

```sh
rda export --out spec/agx.rda                 # check it in beside your notes
rda close && rda open kext.macho --fresh      # the same binary, built again
rda batch spec/agx.rda --keep-going           # there, or on another machine
```

The export holds what you, or your scripts, changed since `rda open`
finished: patches, types, functions made or removed, prototypes, names,
comments, local variables and tags. What no command can make again (an
operand's form) is named in a note. What IDA changed by itself is left
out, so a database that was only read holds no work, and `rda rm` and
`rda prune` need no `--force` for it.

> [!IMPORTANT]
> `--out FILE` refuses to overwrite a file holding settings the database
> lacks: a database built again and not replayed would drop them. `rda
> batch FILE --keep-going` puts them back; `--force` writes the export
> without them.

### Another build

A new build moves its functions. `--for OTHER` writes the commands for
its database, each address moved through `diff prog`'s matches:

```sh
rda open kext-1490.macho --name next
rda export --for next --out next.rda      # the note counts what it left out
rda -d next batch next.rda --keep-going
```

What is set on a function moves to its match. What is inside one moves
only where the code is the same. Data and patches stay behind ([the
rules](COMMANDS.md#another-build)).

Addresses you cite elsewhere (notes, tickets, scripts) move with `diff
addr`:

```sh
grep -oE 'fffffe[0-9a-f]{10}' notes.md | sort -u | rda diff addr - --vs next -o tsv
rda diff addr main+0x10 Foo::vtable --vs next -f changed   # the ones to read again
```

## Compare two builds

Go from wide to narrow; `old` is the other build's alias:

```sh
rda diff images --vs new.kc -d old.kc         # an OS update: the kexts it changed, the most changed first
rda diff images AGXG15C --vs new.kc -d old.kc # one's functions that did
rda diff prog --vs old -f 'changed AND NOT numbers'   # matched functions whose code differs
rda diff prog --vs old -f only                # functions one side lacks
rda diff fn F --vs old --normalize            # their C, line by line
rda diff fn F --vs old --depth 2              # F and its callees: the functions whose C differs
rda diff fn F G                               # two functions here
rda diff data Foo::vtable+0x10 0x800 --vs old --as ptr   # slot by slot, by what each points to
```

- **`diff images`** compares two kernelcache files kext by kext, with no
  database: one kext in a second, all of them in about ten.
- **`diff prog`** matches every function of two databases ([what
  `changed` and `numbers` mean](COMMANDS.md#rda-diff)).
- **`diff fn`** shows what changed in the C.

## Patch a binary

```sh
rda patch nop fffffe0008e852fc -n 2           # NOPs over 2 instructions (x86, ARM, Thumb)
rda patch bytes main+0x10 '20 00 80 52'       # any bytes
rda patch asm main+0x10 'CBZ W0, loc_1613F8'  # instructions as dis prints them
rda patch ls
rda patch rm main+0x10                        # back to the original bytes
rda patch export kext.patched                 # a copy of the input, patches applied
```

`dis` and `dec` show a patch at once. One in a segment IDA made, with no
bytes in the file, can't be exported to it.

## Script with Python

```sh
rda py '[row({"name": qualified(f)}) for f in functions() if ida_funcs.calc_func_size_ea(f) > 8000]'
rda py 'm = rda.cxx.current(); len(m.sites)'      # the C++ model
rda py -F name -- ARGS                            # name.py, from the workspace's script directory
```

[Python](COMMANDS.md#python) lists the helpers in scope, and
[Settings](USAGE.md#settings) the script directory (`scripts_dir`).

## Common mistakes

Another tool's words, and shell habits that go wrong with rda:

| Typed | Instead |
|---|---|
| `rda fn show F`, `rda sym find X` | `rda fn get F`, `rda sym ls X` |
| `rda xref ADDR`, `rda cg ADDR` | `rda xref to ADDR`, `rda cg callers ADDR` |
| `rda search X` | `rda find str X`, `rda find c X` or `rda fn ls X` |
| `timeout 60 rda …` | `rda --timeout 60 …`: it says how far it got, and prints the rows it has |
| `2>/dev/null` | `2>&1`, or `-q` (keeps the line saying a list was cut) |
| a Python loop over `get_qword` | `rda mem read A --as 'struct { u32 n; void *fn; }' -n N` (one row a record) |
| `rda dis $((0x100003f48 + 8))` | `rda dis 0x100003f48+8`: `$((…))` prints decimal, and bare digits are hex |

## Quick reference

The habits that matter most, to paste into your notes or a project's
`AGENTS.md`:

```markdown
## rda: IDA from the command line

- `rda --help`, `rda help COMMAND`, `rda help targets|filter|formats`.
- Keep stderr (`2>&1`): its `[rda]` notes qualify the answer, and an
  error's `tip:` lines say what to run.
- Bound a command with `--timeout SECS`, not `timeout N rda …`: it says
  how far it got. A build either stops goes on in the background
  (`rda status`): run the command again, it goes on from there.
- Read slices with rda, not the shell: `dec F --grep RE -C 2`,
  `--lines A:B`, `--at ADDR`; `dis F -n 20`; lists take `-f`, `--fields`,
  `--count`.
- `ls PATTERN` is text with `*`, or a regular expression when written as
  one (`fn ls 'init|start'`, `'^AGX'`), any case.
- Add to an address with rda (`ADDR+0x18`, `F-8`): bare digits are hex,
  and the shell's `$((…))` prints decimal.
- Writes undo with `rda undo`; `rda export --out FILE` keeps the work.
- A busy or stuck IDA process: `rda status`; `rda -d DB close --force`.
```
