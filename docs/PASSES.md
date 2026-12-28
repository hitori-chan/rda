# Recovery passes

`rda open` runs these after IDA's analysis, to add what it leaves out:
functions, references, prototypes, types. This page has what each does,
and how it decides. [Architecture](ARCHITECTURE.md) has the rest of rda,
and [Research](RESEARCH.md#what-rda-adds-to-idas-analysis) what the
passes find. The files named here are in `python/rda/`.

- [The passes](#the-passes), and [how they run](#how-they-run)
- How they decide: [object files](#object-files), [the Linux
  kernel](#the-linux-kernel) and [its own types](#a-kernels-own-types),
  [a variable number of arguments](#a-variable-number-of-arguments),
  [segments and memory](#segments-and-memory), [calls that never
  return](#calls-that-never-return), [the unwind
  table](#the-unwind-table), [functions nothing
  calls](#functions-nothing-calls), [functions run
  together](#functions-run-together), [code a compiler
  outlined](#code-a-compiler-outlined), [C++](#c), [dispatch
  tables](#dispatch-tables). Go's is in
  [Architecture](ARCHITECTURE.md#go-programs)

## The passes

```mermaid
flowchart TB
    A[IDA's analysis] --> code
    subgraph code [code and pointers]
        direction LR
        p0[relocs] --> p0b[linux] --> p1[fixups] --> p1b[bss] --> p1c[execs] --> p2[noreturn] --> p3[symbols] --> p3b[prologues] --> p3c[unwind] --> p4[split] --> p4b[btf] --> p5[pointers] --> p5b[uncalled] --> p5d[outlined] --> p5c[variadic] --> p6[imports] --> p6b[slots]
    end
    code --> c
    subgraph c [C and C++]
        direction LR
        p7[rodata] --> p8[strings] --> p9[virtual] --> p10[types] --> p11[calls] --> p11c[go] --> p11b[dispatch] --> p12[comments]
    end
    c --> B[the baseline export compares with]
```

| Pass | Does |
|---|---|
| [`relocs`](#object-files) | in an object file, applies the relocations of RISC-V's jumps and loads from the GOT, which IDA leaves, and makes the functions it cut there whole; on AArch64 and RISC-V, gives each of other files' variables the room its uses need |
| [`linux`](#the-linux-kernel) | in the Linux kernel and its modules, leads to the code behind static keys and after warnings, and keeps the parameters and results of traced functions |
| `fixups` | writes the pointers a Mach-O's chained fixups describe where IDA left the words as linked (a firmware, `MH_PRELOAD`), and makes the functions they point at |
| [`bss`](#segments-and-memory) | maps the memory a raw image's functions reach just past its end, where the file declares none |
| [`execs`](#segments-and-memory) | in a Mach-O, classes as code the executable segments whose headers don't say they hold any, and makes the functions there |
| [`noreturn`](#calls-that-never-return) | gives calls into other images an `EXTERN_CALLS` segment and references, marks the callees that never return, and unmarks what IDA marked wrongly |
| `symbols` | makes a function at each symbol left on code |
| `prologues` | makes a function at each `PACIBSP` in code no function holds, where the instruction before doesn't run into it |
| [`unwind`](#the-unwind-table) | from the unwind table of an ELF (`.eh_frame`) or a 64-bit Windows program (`.pdata`), and an object file's symbols: marks the callees that never return, ends functions where they end, makes those IDA left out, and gives each part a compiler moved to its own function |
| [`split`](#functions-run-together) | makes again the functions IDA ran together |
| [`btf`](#a-kernels-own-types) | gives the functions of the Linux kernel and its modules, and those a module calls of its kernel, the prototypes and types the kernel keeps of itself |
| `pointers` | makes the aligned words in data that point into a segment offsets, so a vtable slot refers to its method; not in a cache's own tables |
| [`uncalled`](#functions-nothing-calls) | makes the functions nothing calls: those only a pointer refers to, those others end with a jump to, and those nothing refers to |
| [`outlined`](#code-a-compiler-outlined) | on AArch64, marks the code a compiler moved out of several functions into one of its own, so that their C has it in place, and tells IDA how it moves their stack |
| [`variadic`](#a-variable-number-of-arguments) | on x86-64 (not Windows) and AArch64, gives the functions with a variable number of arguments a prototype with `...`, so that their callers have no parameters of theirs |
| `imports` | names the other images' addresses that a thinned kext's GOT cells and vtable slots hold `ext_…`, for `sym copy` |
| `slots` | gives a call through a pointer slot a reference to the slot's target, and the slot its target's type (`LDR X16, [X17]; BLRAA X16, X17`, a dyld cache's calls of `___chkstk_darwin`: untyped, the stack probe reads as returning a value, which spoils its caller's arguments) |
| `rodata` | makes a value in read-only data the code writes `volatile`: XNU sets its `SECURITY_READ_ONLY_LATE` variables at boot, and Hex-Rays would take the file's value for a constant and drop code |
| `strings` | makes one UTF-32 string of the one-character UTF-16 strings IDA cut it into |
| [`virtual`, `types`, `calls`](#c) | C++: calls' targets, classes and methods typed, calls typed |
| [`go`](ARCHITECTURE.md#go-programs) | a Go program's parameters and tags |
| [`dispatch`](#dispatch-tables) | names a user client's external methods and a kernel's system calls and traps, and comments its MIG routines with their message IDs |
| `comments` | records IDA's own comments, so `cmt ls` lists only those added since |

## How they run

`recover/` holds the passes, and its `__init__.py` lists them. Each is
idempotent, and versioned in the netnode `$ rda`, so an upgraded rda runs
only those that changed.

- **One that finds something makes others run again**
  (`recover._AGAIN`): functions `split` made again change what `slots`
  and the C++ passes see.
- **One that fails** costs only what it would have found. `recover`
  notes the error and the package that met it, and goes on; the same
  package doesn't run that pass again by itself. What IDA refuses of one
  class costs that class.
- **Once a cache's images are loaded**, an open that fails for anything
  but Ctrl-C keeps the database, saved, and the same command goes on
  from there.
- **What a person did stays** ([the
  baseline](ARCHITECTURE.md#the-baseline)): a pass deletes no function
  they worked on, makes none they removed, and keeps their names and
  comments. It keeps their types but for three corrections: `types` sets
  a method's `this` to its class, `rodata` adds `volatile`, and `slots`
  types a pointer slot that isn't one to a function with parameters.

## Object files

`relocs` reads the relocations of an ELF object file (`.o`, `.ko`;
`elf.py`) and does what a linker would, where IDA doesn't ([IDA
notes](IDA.md#object-files)):

- **RISC-V's jumps** left to the linker are written into the code. The
  functions IDA had cut there are made anew, from the start of each to
  the end its symbol gives, so none keeps a frame from when it was in
  pieces.
- **RISC-V's loads from the GOT** become the `addi` a linker relaxes
  them to: IDA makes no GOT, and reads the variable's value for its
  address.
- **Other files' variables** lie 8 bytes apart in IDA. On AArch64 one
  that a relocation reaches outside its 8 bytes moves to the end of the
  segment, with the room it needs. On RISC-V every one that isn't called
  does, with the 2 KB a load after its relocation can reach. One a
  person typed or commented stays.
- **Functions of other files** that code only jumps to (`b memset`) are
  made functions.

A patched instruction is never written, and a variable that one uses
stays where it is.

## The Linux kernel

The kernel patches its own code as it runs, and tells apart what looks the
same. `linux` (`linux.py`) gives the kernel and its modules what IDA can't
see in the code alone. Its tables are sections, or in a linked kernel lie
between two of the file's symbols:

- **Static keys** (`__jump_table`). `if (static_branch_unlikely(&key))` is
  a `nop` that the kernel makes a jump while the key is on, or a jump it
  makes a `nop`. The instruction gets a reference to where its jump goes
  and one to the key, so `xref to` the key finds it. In the C the test is
  there, `if ( key != 0 )`, and `dec` says in a note that it stands for a
  `nop` or a jump.
- **Warnings** (`__bug_table`). `WARN_ON()` and `BUG()` are the same trap
  (`ud2`, `brk`), and the code goes on after the first only: the entry's
  flags tell them apart. A function that IDA had cut at a warning gets the
  rest, and so do its callers, cut at their calls. The C has `__WARN()`. A
  warning with a message calls `__WARN_trap` on x86, whose own trap returns
  too; the call is typed with the arguments its message's format asks for,
  unless another warning shares it.
- **`call __fentry__`**, at the start of a function that can be traced on
  x86, is a `nop` unless it is. The C is without it: Hex-Rays takes it for
  a call that leaves no parameter in its register.
- **`jmp __x86_return_thunk`** is a return, and `call
  __x86_indirect_thunk_rax` calls what `rax` has. Hex-Rays knows both by
  these names alone. The kernel's functions have a second one (`__pi_…`,
  `__x86_indirect_thunk_array`), which IDA may keep, and in a module IDA
  gives the first away where it takes such a jump, after a trap, for a
  function: the pass gives the names back.

A note counts the keys whose place has neither a `nop` nor their jump, and
says so when a table has a layout rda doesn't know: that of a kernel whose
entries hold whole addresses (32-bit ARM, MIPS). In a stripped kernel no
symbol says where the static keys are, nor which functions are
`__fentry__` and `__x86_return_thunk`: a note says that too, and the
warnings alone are read. Functions a person worked on and data they typed
stay.

## A kernel's own types

A Linux kernel carries the prototype of nearly every function and every
structure of its own (BTF), and so does a module, stripped or not. IDA
doesn't read them; `btf` does (`btf.py`, `btftypes.py`, `linuxtypes.py`),
unless the file has debug information, which says more.

- **A module's types go on from its kernel's**, by number, and mean
  something else with another build's. The pass takes the file `rda open
  --btf` names, or else the running kernel or an installed one of the
  module's release, and only if every number and name fits. A note says
  when there is none. `info` has the file (`btf`), which later opens and
  `export --fresh` read again. A module without types of its own gets
  those of what it calls; the release alone tells its kernel, or for a
  later open that the file is the same.
- **A module built outside the kernel's tree** (DKMS) names what it uses
  of the kernel in a list of its own (`.BTF.base`). `btf.rebased` finds
  each in the kernel by its name and size.
- **What gets a prototype**: the file's functions, found by every symbol
  they have, and those a module calls of its kernel. One a person gave
  stays, and so does the mark of a function that never returns. What
  another module exports isn't in the kernel's types; under the name of a
  static function of the kernel it gets that one's prototype.
- **Assembly is `void f(void)`** in BTF, whatever it takes: `memset`,
  `__get_user_4`. So is a function that takes nothing. The pass doesn't
  believe it where the function reads a register its caller set, where a
  call has just put an argument in one or reads one the function was free
  to change, and of what inline assembly alone calls: there IDA's own
  prototype stays.
- **Types** are made as far as those prototypes lead, each checked for its
  size and its members' places. One IDA has from a library gives way,
  but for an equal one. Another type or enumerator of a name is `name_2`.
- **Types that can't be made** are none of a kernel's: one part of itself,
  or structures without a name, a copy in each that holds them, that
  multiply. A note says so, and nothing of the file's is read.
- **A structure IDA lays** on what a call passes stays only where the
  file's symbols have a variable that large; where there is none, what was
  there comes back ([IDA notes](IDA.md#types-and-names)).
- **On 32-bit x86** the kernel passes arguments in `eax`, `edx` and `ecx`,
  and the prototypes say so, but of a function that reads them from the
  stack (`asmlinkage`).

Where the kernel goes from a member to the structure around it
(`container_of`), the C has an element before the pointer:
`inode[-1].i_data.i_mmap` is at the right address, but no `i_mmap`. `xref
to` a member and `fn mem` say which `element` a row is in.

Functions GCC made another of (`f.isra.0`) or split off (`f.cold`) have
other parameters, and get none; nor does one that is passed, by value, a
structure [IDA ends at](IDA.md#types-and-names).

## A variable number of arguments

Hex-Rays knows a function like `fail(format, ...)` by the SSE or SIMD
registers it keeps.

- **On x86-64 it knows only once it has decompiled it.** Before that, a
  caller passes it whatever the six argument registers hold, takes those it
  doesn't set as parameters of its own, and so do its callers. Of the
  functions of libgit2, one in five had more in the C than they take
  ([measured](RESEARCH.md#parameters-nobody-gave)).
- **A kernel or firmware keeps no such register**, so it never knows. On
  x86-64 it counts up to 26 parameters, and finds no C for a function that
  gives fewer; on AArch64 nine, or eight `double` before the `...`.

The `variadic` pass (`variadic.py`, `variadic_arm64.py`) reads how many
arguments a function names in the `va_list` it fills, and gives it a
prototype with `...`: Hex-Rays' own where that says as many, which has the
types too. An argument that calls pass a string for is a `const char *`. The
`va_list` says as well how many `double` or `float` are named, or the
function's C does where a compiler leaves that out; they come after the
others in the prototype, for no code says how the source mixes them. The
prototypes Hex-Rays had guessed for the callers, and for theirs, go. What a
person typed stays.

A decompile of such a function leaves the prototype (`variadic.held`). Some
read an optional argument straight from its register (`open`'s third):
their own C has it as a parameter, their callers' the `...`, and `dec` says
so. `lvar rename` and `retype` of a parameter that is named keep the `...`;
of another they can't, and say so. Its import stub gets the same prototype,
also where IDA knows the function itself: callers call it by the stub.

It runs after `uncalled`, which makes the functions only jumps lead to: IDA
has such a one as a part of its callers.

Not found: one that names all the registers' arguments on AArch64, since it
keeps none to count, and those of Windows and Apple's AArch64, whose
`va_list` is a pointer.

## Code a compiler outlined

LLVM with `-Oz` (Apple's firmware, Swift and Objective-C, Android) moves
instructions that several functions have alike into one of its own,
`OUTLINED_FUNCTION_12`. It is no function: it works on the registers and
the stack of those that call it, sets their `x9`, or saves their `x19`.
Hex-Rays puts it back into their C where IDA has it as outlined. IDA goes
by the name, and only by a Mach-O's: in an ELF, and wherever the names are
gone, the C of the callers lacks what it does, has parameters nobody
passes, or there is none ([measured](RESEARCH.md#code-a-compiler-outlined)).

`outlined` (`recover/outlined.py`) marks such a part (`FUNC_OUTLINE`). It
is short, has no jump inside and no name, and is called or jumped to, but
nothing points at it. And it does what no whole function does:

- it reads a register no caller sets for a function (`x9` to `x14`, `x19`
  to `x29`), or the flags; one that keeps them all in memory, as
  `setjmp` does, isn't taken for one;
- it changes one of `x19` to `x29` without saving it;
- it returns with a value where no caller looks (`x9`, the flags of a
  `cmp`); a load, a zero or a compare's difference there says nothing, nor
  does one left for a function it jumps to: assembly does that, as XNU's
  `mov x15, #20; b …`, a gate's number;
- it returns with the stack moved;
- without a frame of its own, it passes on an address in the stack, puts
  a register there that it didn't set (`stp x9, x8, [sp]`), or returns
  having put something there: it is its caller's.

Which registers an instruction reads and sets comes from its bits
(`a64.py`), not from IDA: it has `umull` set its first source, and `svc`
read nothing. Code with an instruction that says too little, as `svc`,
is no part. Swift's `x20` to `x22`, in which its functions get and
return something, say nothing; nor do any of these registers where one
in 20 of the program's whole functions reads one at once, as in OCaml,
Dart or Haskell. Functions nothing refers to don't count there: IDA makes
some of the code that handles an exception, which goes on in the registers
of another.

A compiler puts the parts one after another, behind a file's functions.
So one beside them is a part too where it uses the stack without a frame,
or returns with something in `x2` to `x15`, which few functions do; and so
are those between two parts, with nothing else there. One that only reads
`x20` or `x22`, as Swift's functions do, is one right beside a part. A mark the pass made and wouldn't make now
goes when it runs again; a person's stays.

**The stack.** A part may save the registers of a function and make its
frame. IDA takes the call for one that leaves the stack where it was, and
has every variable of the caller in the wrong place. The pass works out
where the stack is at each instruction and tells IDA at each place a jump
leads to ([IDA notes](IDA.md#the-api)); the variables a person named
move along.

Not marked, so its callers' C calls it: one that ends with a jump into a
function that calls it, for which Hex-Rays has no C once it is in place,
or to where IDA has no function (another file's, in a Mach-O object),
where the C would end; and one at the edge of its kind that does nothing
a function wouldn't, as `mov w0, #3; b …` (up to 3 in 100). Go's compiler
makes none.

## Segments and memory

- **`bss`** is for an ARM64 ELF with no BSS segment whose file stops at
  the image's last byte. It maps one run of pages from there that the
  functions' ADRPs reach, none more than 1 MB past the last, 4 ADRPs or
  more. IDA's `abs` and `.prgend` segments go, and IDA analyses the code
  again.
- **`execs`**: IDA takes a segment's class from its sections, and
  decodes in a DATA one only what something reaches; a protector moves
  code and import stubs there. Functions go at symbols, at addresses
  data cells hold, at import stubs, then at prologues, each only where
  every instruction decodes, through direct jumps, to a return, an
  indirect jump or a call that doesn't come back. Firmwares
  (`MH_PRELOAD`) and sections IDA knows are data stay as they are.

## Calls that never return

`noreturn` marks a callee when at least 2 of its call sites, and 20% of
them, are followed by data, a function start or a trap.

- **An import** never returns if IDA lists it as one that doesn't, its
  library declares it so, or it is one of the Linux kernel's that a
  module may call (`linux.STOPS`: `__fortify_panic`, `do_exit`). Any
  other import of an ELF is marked only when each call of it shows so
  ([the unwind table](#the-unwind-table)).
- **A mark that is wrong goes**: a function with a way out (a return, a
  jump into another image or to other code not known to stop, one
  through a register that is no switch) returns again, and the code cut
  from its callers is joined back. A library function that IDA knows by
  its code, and lists as never returning, keeps its mark, whatever a
  person calls it since: Microsoft's `exit` ends with a `ret` nothing
  gets to.
- **Go's `gopanic` and `throw`** never return, and are known by the
  names its compiler ends a block at (`golang.STOPS`). Without the mark
  their callers run on into other blocks' code ([how
  many](RESEARCH.md#go-programs)).

## The unwind table

A function nothing calls, whose address only data or a register has, is
one IDA often leaves out ([how many](RESEARCH.md#linux-programs)). IDA
also runs one function into the next after a call it doesn't know never
returns, and takes one that others end with a jump to for a tail of
theirs. The table has where each function ends, and an object file's
symbols have it for those the table lacks.

- **A callee is marked** only when every call of it shows that it never
  returns: the function ends there, or a trap follows, or another block
  that ends so. That one call never returns doesn't settle it: glibc's
  `error(1, …)` ends functions, and `error(0, …)` returns. In doubt it
  isn't marked, since a wrong mark hides the code after the calls.
- **An entry inside another function** is a function when a pointer in
  data refers to it or another function jumps to it.
- **A part the compiler moved out of a function** has an entry too: its
  record starts with a frame, or follows its function's, whose jumps
  alone lead to it.
- **A symbol for such a part** (GCC's `f.cold`) has IDA make a function of
  it, and `f`'s C end in a call that isn't there: `return f.cold(v5);`.
  It is given back to the one function whose jumps lead to it, with or
  without a table ([how many](RESEARCH.md#parts-with-a-symbol)); its name
  stays, as a label. That function has its name, or jumps there with its
  frame still there: one may be named `cold` itself (Zig's `t.cold`). Not
  one a person named, typed or commented on, and not in a Mach-O, where
  Clang's `f.cold.1` is a function that `f` calls.
- **A call that ends a function** and isn't marked, as `error(1, …)`, has
  no way on to the function right behind it, which the C had a call of.

### On Windows

- **Parts.** The table says which records are parts, and on x64 of which
  function. On ARM64 a part too far for a branch is reached through a
  jump the linker puts between two functions, and IDA gives that jump,
  and the part, to the function before it ([how
  often](RESEARCH.md#windows-programs)). There a part, or such a jump, is
  of the one function whose code leads to it.
- **Ends.** A record that ends with a trap after a call says the call
  never returns: MSVC's trap, not Clang's `BRK #1`, which is any trap's.
  An assertion writes the same (`trace(); __debugbreak();`), so an
  import is marked only when IDA knows it for one.
- **What it lacks.** A function with no frame has no record.
- **Where it is**, the header says: a program for ARM64 and x64 both
  (ARM64X) has two in `.pdata`.

## Functions nothing calls

For `uncalled`, on x86 and AArch64, what a pointer refers to is a function
when no function or unwind record holds it, nothing runs or jumps into it,
and it reads as one: every instruction decodes, no jump leaves it but to a
function's start, and filler or another target follows its end. The pass
doesn't run in a cache's database, whose functions have names.

- **Where it looks**: only sections of code alone (a Mach-O's `__const`
  is executable too), and nothing that is read or written as data, or
  that is a string, a pointer, or has a name or a type: any number under
  0x10000 decodes on ARM64, as `UDF`.
- **On x86**, where any byte may start code, it must be aligned or
  follow code, filler or another found, and have no instruction that
  code hardly has (`sahf`, but behind `fnstsw`).
- **One that jumps past others** is read after them, as they are no part
  of it.
- **An interpreter's labels** (`goto **pc++`) read so too, but for the
  jump through a register that ends each: such code is left alone, and
  so is what the pointers beside its own refer to.
- **A part of one function that two or more jump to**, each with its
  frame gone, is a function when nothing else leads into it or out of
  it.

What nothing refers to is found by where it lies, on x86, ARM, MIPS,
PowerPC and RISC-V: the code between two functions is read from its start,
one whole function behind another ([how
many](RESEARCH.md#functions-nothing-refers-to)). IDA leaves many of them
out of a program without an unwind table. It looks in the same sections, so
not in a raw image, where data may be anywhere.

- **It ends** where nothing goes on, past what its own jumps lead to. A
  jump ahead that always goes counts as a call of the next function,
  unless the code there jumps back: a loop entered at its condition, or a
  part set behind the rest.
- **It is a part of another**, and stays code, when a jump leads into it
  or it jumps into another's middle, when it is right behind a call, or
  when it first gives stack back.
- **In doubt it is none**: padding behind a call may end a function, or
  align the loop that comes next. The end of one that IDA made a function,
  which nothing refers to, goes back to it, but not one a person made or
  named.
- **Data reads as code by chance**, so the last function before something
  that doesn't read is left out too, and so is what doesn't start where
  9 in 10 of the program's functions do (at a multiple of 16, say), but
  for one right behind another that starts with a frame.
- **A hash of its type** before a function (Clang's kCFI) is no part of
  it. On AArch64 it may be any instruction, and such a program is left
  alone.
- **Behind a `switch`** whose table IDA doesn't have come its cases, and
  nothing there is read. Once a function has one, IDA finds the table, and
  the pass goes on behind it.

## Functions run together

`split` deletes a function that holds a call's target past its entry,
and makes one at each run of its code, the highest first
([why](IDA.md#functions-and-segments)). A target IDA guessed, of a call
that says itself where it goes, is none ([IDA notes](IDA.md#x86)).

## C++

- **`virtual`** gives a call its targets as references (none when it may
  reach more than 16), and takes back one it made that the signatures
  rule out.
- **`types`** gives each method a prototype with `this` a pointer to its
  own class, from its mangled name (of classes that share one, the class
  whose vtable holds it), where IDA made none or guessed another. A
  pointer to a type the database lacks points to a declaration of it;
  anything else IDA can't read is a register's worth. It links
  `Class_vtbl` to each vtable, sizes each class's structure from its
  registration or `kalloc_type` view, and derives it from its base's
  (`struct D : B`) when the class has a vtable of its own. Other
  functions get the prototype their mangled name says too.
- **`calls`** types a call with its method's prototype (`set_op_tinfo`),
  so the C keeps the arguments Hex-Rays' guess at an untyped call drops.
  A call no name settles gets what its signed slots agree on, and one
  through a vtable the code names (a super call) its slot's function's;
  one typed by hand stays.

[The C++ model](ARCHITECTURE.md#c-model) says where the classes and the
calls' targets come from.

## Dispatch tables

- **External methods.** `dispatch` reads the table an `externalMethod`
  hands IOKit: an `IOExternalMethodDispatch2022` (0x28 bytes, table in
  `X3`, count in `X4`), with IDA's register tracker and both sides of a
  `CSEL`; or the older `IOExternalMethodDispatch` (0x18 bytes), by
  following each path from the function's start with its comparisons of
  the selector (`_paths`): a table indexed below that bound, or an entry
  of its own.
- **System calls and traps.** `sysent` and `mach_trap_table` are the
  runs of entries holding code as long as the names the kernel keeps
  (`syscallnames`, `mach_syscall_name_table`).
- **MIG subsystems** are found by their layout.
