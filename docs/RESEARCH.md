# Research

What was measured of IDA, ida-nexus and rda's analyses, and how rda's
answers were checked. [Architecture](ARCHITECTURE.md) says what rda does
about each.

| Main result | Section |
|---|---|
| A new process calls IDA in 2.7 ms from Rust; Python takes 74–83 ms to start | [A call](#what-a-call-costs) |
| IDA analyses a kext in 8 s, Ghidra in 103 s; rda's passes take 10 s more and recover the 7 functions IDA misses | [IDA and Ghidra](#ida-and-ghidra-on-the-kext) |
| rda finds 4,708 virtual calls in that kext; tools that follow one of the two forms of a slot's offset find 2,651 | [Virtual calls](#virtual-calls) |
| Opened by itself, that kext has references at 2 of its 4,778 virtual call sites in IDA, and at 1,398 after rda's passes | [Virtual calls](#virtual-calls) |
| Where a compiler outlined code (`-Oz`), 1,261 of 1,938 functions' C has the right parameters in IDA, 1,834 after rda's passes | [Code a compiler outlined](#code-a-compiler-outlined) |
| In a stripped Go program 1,173 of 1,187 functions decompile with the right parameters, 420 in plain IDA | [Go programs](#go-programs) |
| A first search takes seconds to minutes, the next of its kind milliseconds to 1.2 s | [Searches](#searches) |
| The C `find c` searches differs from a rebuild's in 5 of a kext's 2,715 functions; in 149 if it isn't settled | [`find c`](#find-c) |
| Two releases' kernelcaches, 200,000 functions each, are compared from their files in 8 to 13 s, without IDA | [Diffing](#diffing) |
| Of 97 real databases, 54 hold no work by rda 0.45, 24 by 0.44 | [What counts as work](#what-counts-as-work) |
| Without its relocations applied, a RISC-V object file's branches go to themselves; with them, zlib's C is that of a build that needs none | [Object files](#object-files) |
| In a Linux kernel module 1,559 of 1,799 traced functions have no parameter in IDA's C, 85 with rda's `linux` pass | [The Linux kernel](#the-linux-kernel) |
| With a Linux kernel's own types, the C of 40 of its modules names 283,199 members, 17,900 without | [A kernel's own types](#a-kernels-own-types) |
| A cancel that meets the end of a call can hang an ida-nexus worker for good | [The deadlock](#ida-nexus-deadlocks-on-an-interrupt-as-a-call-ends) |
| rda and [gd](../README.md#also-try) find the same 2,713 functions in the kext, and the same calls to 138 of 150 of them; each difference is explained | [QA](#qa) |

**Contents**

- [The binaries and the setup](#the-binaries-and-the-setup)
- [What rda adds to IDA's analysis](#what-rda-adds-to-idas-analysis):
  [IDA and Ghidra](#ida-and-ghidra-on-the-kext), [kernelcaches and dyld
  caches](#kernelcaches-and-dyld-shared-caches), [virtual
  calls](#virtual-calls), [Objective-C sends](#objective-c-sends),
  [dispatch tables](#dispatch-tables),
  [prototypes](#prototypes-and-this), [noreturn](#the-noreturn-pass),
  [code a compiler outlined](#code-a-compiler-outlined),
  [Linux](#linux-programs) and [Windows](#windows-programs) programs,
  [object files](#object-files), [the Linux kernel](#the-linux-kernel)
  and [its own types](#a-kernels-own-types), [raw
  images](#raw-images-wrapped-in-an-elf), [Go](#go-programs),
  [Rust](#rust-programs), [mixed
  boolean-arithmetic](#mixed-boolean-arithmetic)
- [Searches](#searches): [indexes and lists](#indexes-and-lists),
  [memory accesses](#memory-accesses), [`find c`](#find-c)
- [Databases](#databases): [what counts as
  work](#what-counts-as-work), [diffing](#diffing)
- [IDA and ida-nexus inside](#ida-and-ida-nexus-inside): [a
  call](#what-a-call-costs), [memory](#what-an-ida-process-takes),
  [ida-nexus's
  deadlock](#ida-nexus-deadlocks-on-an-interrupt-as-a-call-ends)
- [QA](#qa)

## The binaries and the setup

| Name | What |
|---|---|
| kext | `AGXG15C_1483`, an arm64e kext opened by itself: 1.2 MB, 2,715 functions |
| kernelcache | `kc1483_mac15j`, the 105 MB file |
| kext set | the database of AGXG15C made from that kernelcache: the kernel and 9 kexts, 32,002 functions |
| firmware | `armfw_g15c_1483`, AArch64 without symbols: 882 functions |
| libLLVM | Apple's, a 100 MB dylib: 8.2 million instructions |
| dyld cache | macOS 27.2's: 4,115 images, 8.4 GB in 82 files; the database of BiometricSupport in it: 3,547 functions (3,669 in 27.3's) |
| daemon | `biometrickitd` from macOS 27.2, Objective-C and Swift: 1.3 MB, 6,031 functions |
| goclient | rda's Go test program (`tests/fixtures/goclient`): Go 1.27.5, stripped, 1.3 MB, 1,750 functions in IDA alone, 1,749 after rda's passes |

IDA 9.5 and ida-nexus 0.13 to 0.15 on one Linux machine, October to
December 2026, one IDA process at a time ("busy" where others ran).
Ghidra is 12.1 or 12.2 through [gd](../README.md#also-try).

## What rda adds to IDA's analysis

How much IDA's analysis leaves out, by kind of binary, and what rda's
[recovery passes](PASSES.md#recovery-passes) add to it.

### IDA and Ghidra on the kext

IDA is the faster of the two and misses 7 functions, which rda's passes
add.

| | Ghidra 12.1 (gd 0.7) | IDA | IDA + rda's passes |
|---|---|---|---|
| Analysis | 103 s | 8 s (0.5 s to reopen) | +10 s |
| Functions | 2,841 | 2,708 | 2,715 |

- **The 7 functions** each end in a call that never returns, with a jump
  table after it. For 6 the callee is in the kernel, at an address the
  kext doesn't map; for 1 it is a trap IDA didn't mark. The passes
  recover all of them, whole. Ghidra truncates 5
  (`drainFirmwareEventRing`: 920 bytes, 3,972 in IDA).
- **Ghidra's extra functions are bugs**: 129 split at PACIBSP, and 13
  `__kalloc_type` statics made 1-byte functions. gd 0.8's passes on
  Ghidra 12.2 join the splits ([QA](#qa)).
- **Vtable slots** have no xrefs in IDA until their words are made
  offsets (0.3 s).
- **Constants**: on 17 values IDA missed nothing, and found more in the
  functions Ghidra truncates.

### Kernelcaches and dyld shared caches

A cache's shared part is loaded once and copied for each set of images,
since a whole kernelcache is too big to query: its C++ analysis peaks at
3.9 GB.

| Load | Time | Holds |
|---|---|---|
| a kernelcache's kernel alone | 164 s | 20,835 functions |
| the kext set: a copy, 9 kexts, analysis and passes | 87–93 s in October, 381 s busy; 124 s with 0.32 | 32,002 functions |
| the whole kernelcache (9.4) | 1,601 s, 1.58 GB resident | 198,982 functions, a 1.33 GB database |
| a dyld cache's header | 5 s | 20 MB; 242 before 0.50 |
| a copy + BiometricSupport, saved and checked | 121 s busy; 309–380 s with 0.49 | 3,669 functions, 273 MB; 963 with 0.49 |

- **What a kext gains from its kernel**: in the kext set all of
  AGXG15C's 6,093 calls into other images land on named functions; by
  itself, 5,778 of its 6,726 `BL`s go to unmapped addresses. The 7
  functions IDA misses there are found here without the passes: the
  kernel's panic functions are known not to return.
- **A dyld cache's image needs little of what it shares.** IDA loads
  libobjc's `__OBJC_RO` (the selectors and class tables of every image,
  124 MB) and a `__LINKEDIT` (55 MB) with any image. BiometricSupport
  refers to 4% of their 64 KB pieces. Since 0.50 rda reads those pages
  alone ([how](ARCHITECTURE.md#kernelcaches-and-dyld-shared-caches)).
  Two images of macOS 27.3 built both ways, BiometricSupport and
  CoreBrightness (13,147 functions): the same functions, prototypes,
  items and names, but for two IDA gives the table itself and its own
  type numbers; and in BiometricSupport the same C, line for line.
  CoreBrightness's database, on a busy laptop:

  | | Size | Starts in | Saved and closed in |
  |---|---|---|---|
  | 0.49 | 933 MB | 65 s | 156 s |
  | 0.50 | 264 MB | 21 s | 23 s |

### Virtual calls

**Both forms of a slot's offset.** An address-diversified call needs the
slot's address as its PAC modifier. clang often builds it as
`mov x17, #off; add x16, x16, x17` rather than `add x16, x16, #off`.
Tools following only the immediate form miss those calls:

![Virtual calls found and named in AGXG15C. The kext alone: calls 4,708 with rda, 2,651 with the immediate form only; named 3,350 and 2,283. In its kernelcache: calls 4,708 and 2,651; named 4,397 and 2,531](img/research-virtual.svg)

Over the whole kext set (on the 9.5 beta), rda finds 26,282 calls and
names 23,366; the immediate form alone gives 15,046 and 12,921.

**Signed slots.** A vtable slot is signed with its method's
discriminator, and the words as linked keep it: 68,151 of the kext set's
slots, read from the input file in 0.15 s.

- They settle 1,176 of its 1,478 sites whose discriminator no name says.
- **Signatures decide over names.** Names settle 22,850 sites. At 10,556
  of them they reach fewer functions than the signed slots do
  (`OSObject::free`: 180, not 260), missing stripped copies such as
  `IOGPUObject::retain_0`. At 102 the names are wrong: they give every
  instance of a template for its own one.
- A kext taken out of a kernelcache holds the pointers its slots
  resolved to: no signature is left.

**IDA 9.5's own references.** Its release notes say 92% of a whole
kernelcache's authenticated calls resolve. Of AGXG15C's sites, which
that day's rda counted as 4,778 (2026-11-15):

| | IDA alone: sites, references | After rda's passes |
|---|---|---|
| the kext | 2, 25 | 1,398, 2,559 |
| AGXG15C in the kext set | 4,742, 86,500 | 4,742, 86,862 |

In the kext set the two agree at 4,661 sites. A kext by itself gets
nothing from IDA; there the `virtual` pass is what gives `xref to`, `cg`
and the GUI the virtual calls.

**Another image's calls.** A display driver has 375 vtable methods that
no call in it reaches. Its family's kext calls 25 of them and another
family 52, each by a discriminator the driver knows. Guessing the
declaring class instead would be noise: methods renamed into each of the
family's 124 classes match 95 of its calls by chance.

**A stripped firmware** has 13,616 virtual call sites and no vtable rda
knows, until one is named by hand.

**Cost.** The C++ model rebuilds in 0.5 s after a rename; a kext's call
sites (6.5 s) are kept on disk. In the kext set naming all of 26,530
sites takes 0.7 s.

### Objective-C sends

Every send names its selector, so rda finds a method's calls by it.
Since Xcode 14 a send calls a selector stub (`_objc_msgSend$save:`),
which sets the selector and jumps to `objc_msgSend`; `[super …]` calls
`objc_msgSendSuper2`. rda reads the selector of every send in both
binaries:

| Binary | Sends |
|---|---|
| daemon | 3,585 through its 923 stubs, 84 `super`; no other call of `objc_msgSend` |
| BiometricSupport | 2,422 through stubs, 30 `super` |

`find calls SEL` takes 2 s in a new IDA process, 10 ms warm.

### Dispatch tables

What the `dispatch` pass finds in the kext set (2026-11-15):

- **`IOExternalMethodDispatch2022`**: 6 tables. IOSurface's root client
  picks its restricted one, both of 57 entries, by a `CSEL`; one handler
  serves all 16 of RootDomainUserClient's.
- **The older `IOExternalMethodDispatch`**: 12 tables and entries in 13
  functions, 8 indexed by the selector below a bound and 4 entries of
  their own. RTBuddy's bounded pointers aren't followed.
- **System calls**: 420 of `sysent`'s 556 and 61 of `mach_trap_table`'s
  128 named; `nosys` serves 95 numbers. One trap's handler is code
  inside another function, so a handler is tested as code, not as a
  function's start.
- **MIG**: 19 subsystems. The kernel keeps no names for their routines.

### Prototypes and `this`

IDA makes no prototype from a mangled name with a type it can't read,
and Hex-Rays then guesses at each call. The `types` pass gives those
methods one, and `this` its own class:

- **The kext**: 453 of 2,411 methods of known classes had none after
  IDA's analysis; none is left without.
- **The kext set**: 9,691 `this` fixed. IDA types the rest as the
  nearest class its type library knows (`IOService *`), the pass as the
  class.

### The noreturn pass

A kext thinned out of a kernelcache keeps IDA's noreturn mark on each
function whose only way out is a tail jump into the kernel (a lock, a
log), and its callers' C stops at the call. Taking the mark back
restores the code cut off in 16 functions of a ProRes driver, 175 of a
HID transport and 169 of an XHCI driver (`start` from 1,088 lines of C
to 1,370).

### Linux programs

Functions nothing calls, whose address only data or a register has, which
the unwind table names (2026-12-23):

- **IDA leaves out** up to 8 in each of eight stripped programs, and 911
  of `libcrypto`'s 12,222, most of them in its tables of algorithms.
- **With the [`unwind` pass](PASSES.md#the-unwind-table)** none of some
  8,000 functions of `libssl`, `libcurl` and `libstdc++` is missing;
  without the three rules there, 22 were.

### Parameters nobody gave

Three C libraries built with `-O2` for x86-64 and stripped, each function
decompiled once, in the order of its address, and held to the debug
information of the same build (2026-12-26). "More" and "fewer" are the
functions whose C has more or fewer parameters than the source:

| | functions | rda 0.58.0: equal, fewer, more | with the [`variadic` pass](PASSES.md#a-variable-number-of-arguments) |
|---|---|---|---|
| libgit2 1.5.1, GCC | 2,666 | 2,012, 130, **524** | 2,488, 157, **21** |
| libgit2 1.5.1, clang | 2,736 | 2,074, 146, **516** | 2,515, 179, **42** |
| zstd 1.6.0, GCC | 472 | 448, 5, 19 | the same |
| zstd 1.6.0, clang | 518 | 486, 14, 18 | the same |
| zlib, GCC | 120 | 112, 8, 0 | the same |
| zlib, clang | 120 | 112, 3, 5 | the same |

- **libgit2's 500** come from eleven functions with a variable number of
  arguments, `git_error_set` first: IDA takes each for one of six
  parameters until it has decompiled it.
- **The pass finds** all eleven in 0.2 s, and in glib and libc, 58 and 71:
  none that isn't one, by their names, and each with the number it names,
  or one more where it always reads the next (`g_strconcat`).
- **libvips 8.19.0** declares 472 in its headers, 49 of which name a `double`:
  the prototype of each has as many arguments, and as many `double`, but for
  one that reads none of its variable ones.
- **What is left** is mostly calls through a pointer without a prototype,
  which take whatever the argument registers hold.
- **Fewer** are mostly parameters the function doesn't use, or two that
  the C has as one `__int128`.

### Code a compiler outlined

Programs for AArch64, stripped, with the compiler's names for its parts as
the answers (2026-12-28). In the last two the linker dropped what nothing
uses, so many parts are called once:

| | functions | parts | the [`outlined` pass](PASSES.md#code-a-compiler-outlined) finds |
|---|---|---|---|
| libgit2 1.5.1 and zlib, clang 23 `-Oz` | 3,178 | 2,030 | 1,973 |
| a Rust program (regex, syn, toml_edit), `opt-level = "z"` | 9,932 | 6,135 | 6,091 |
| AWS-LC, `-Oz` | 1,984 | 1,215 | 1,170 |
| libc++, `-Oz` | 2,086 | 1,002 | 969 |

- **It takes none of their functions for a part.** Nor any in the same
  sources without outlining, at `-O0`, `-O2`, `-Os` and `-Oz`, or in
  Debian's libssl, libsqlite3 and libm, which GCC built. In its libcrypto
  it takes seven routines, in assembly, that work on registers of those
  that call them.
- **Those it misses** do nothing a function wouldn't: `mov w0, #1; ret`.
  IDA marks none by itself; with the names, in an ELF too, it takes all but
  those that jump back to their callers.
- **Apple's code**, its names for the parts left aside: 6,503 of the 6,835
  in macOS 27.3's kernelcache, and 31 more of its 244,863 functions, which
  look like parts without the name.
- **The C** of libgit2's 1,938 exported functions, held to that of a build
  without outlining:

| | parameters: equal, fewer, more | as many calls |
|---|---|---|
| without the pass | 1,261, 513, 162 | 957 |
| with | 1,834, 12, 92 | 1,691 |

- **An Apple GPU's firmware** (G15C, no names; 961 functions): 158 are
  parts. Hex-Rays gave 24 of the functions no C, at calls of 15 it could
  not match with their prototypes; it gives all of them C now.
- **A display coprocessor's** has 1,344 parts in 17,036 functions. The pass
  takes under 2 s for them.

### Windows programs

`python314.dll` of CPython 3.14.11, for each architecture python.org
has, against its PDB (2026-12-24). "Before" is rda 0.50, whose passes
read no `.pdata`; "with" has the [`unwind` and `uncalled`
passes](PASSES.md#recovery-passes):

| | x64 | ARM64 | x86 |
|---|---|---|---|
| functions in the PDB | 9,489 | 9,289 | 8,322 |
| missing before | 60 | 129 | 33 |
| missing with | 15 | 39 | 13 |

- **ARM64's moved parts**: 4,206 of them. IDA had 3,344 in the right
  function, and 850 in the one before the linker's jump to them; rda has
  4,147 right. In the C of 160 functions that have some, `JUMPOUT` went
  from 108 to 2.
- **Ends**: on ARM64, 524 functions ran on past their end; 15 still do.
- **What is still missing**: of the 67, 43 are inside another function,
  as IDA made it, and 24 in none.
- **What the `uncalled` rule for interpreters costs**: 2 of the ARM64
  functions, and none of the others.
- **Time**: on ARM64 the `unwind` pass takes some 9 s of a first open of
  96; on the others both passes take under 3 s.

### Functions nothing refers to

SQLite, zlib and Zstandard's decoder in one static program (musl, no
unwind table, 2,585 to 2,704 functions), built for each processor with
every function kept and then stripped, against the symbols of the
unstripped one (2026-12-27). "Before" is rda 0.59, whose [`uncalled`
pass](PASSES.md#functions-nothing-calls) looks only where a pointer or a
jump leads:

| | missing before | missing with | none, before | none, with | time |
|---|---|---|---|---|---|
| x86-64 | 988 | 17 | 7 | 6 | 4 s |
| x86 | 956 | 17 | 12 | 2 | 5 s |
| AArch64 | 59 | 31 | 8 | 8 | 0.5 s |
| Arm | 30 | 4 | 25 | 25 | 0.2 s |
| Thumb | 78 | 1 | 2 | 1 | 0.6 s |
| MIPS | 213 | 3 | 22 | 21 | 3 s |
| MIPS64 (LE) | 273 | 4 | 40 | 40 | 4 s |
| PowerPC | 19 | 16 | 1 | 1 | 2 s |
| PowerPC64 (LE) | 682 | 183 | 1,344 | 1,344 | 6 s |
| RISC-V 64 | 164 | 39 | 30 | 24 | 0.6 s |
| x86-64, with an unwind table | 2 | 1 | 0 | 0 | 0.5 s |

- **"None"** are functions the database has and the program hasn't. IDA
  makes them: a `switch`'s cases, whose table it doesn't find, and on
  PowerPC64 a second function at each one's local entry, 8 bytes in.
- **What is still missing** is mostly inside another function that ends
  with a jump to it, as IDA made it.
- **`python314.dll`** (x86, as [above](#windows-programs)): five more of
  the PDB's functions, and none that isn't one.
- **A Go program** for PowerPC64 (LE), stripped: 2,317 of its 2,625
  functions before, 2,618 with, and none that isn't one. IDA had put the
  first instructions of most in an array with the zeros before them.
- **libcrypto 3**, 12,230 functions that its unwind table describes: the
  pass adds none, in 1.7 s.

### Parts with a symbol

GCC's part of a function that runs seldom (`f.cold`) has a symbol, so IDA
makes a function of it, and `f` ends in a call that isn't there. Two
modules of Linux 7.3.11, and rda with the parts [given
back](PASSES.md#the-unwind-table) (2026-12-27):

| | `wireguard.ko` | `nfsd.ko` |
|---|---|---|
| functions with such a part | 18 | 154 |
| whose C calls it, before (rda 0.59) | 17 | 154 |
| with | 0 | 0 |
| `JUMPOUT` in their C, before | 2 | 21 |
| with | 0 | 0 |
| time, more than before | 0.04 s | 0.9 s |

- **What such a call hides**: `return wg_newlink.cold();` is
  `dump_stack(); return v10;`.
- **None is left** in `bluetooth.ko` (714), `affs.ko` (43) and
  `squashfs.ko` (32), where static functions of one name have parts of one
  name too.
- **`xref to`** lists what the part reads and writes through a register
  its function set, which was under `*($p + N)` alone.

### Object files

An object file has relocations no linker has resolved. The same C
programs as object files for x86-64, AArch64 and RISC-V, 1,905 questions
whose answers come from the compiler (2026-12-24):

| | right | wrong | known gaps |
|---|---|---|---|
| rda 0.52.1 | 1,827 | 74 | 4 |
| rda 0.53.0, with the [`relocs` pass](PASSES.md#object-files), and `unwind` reading symbols | 1,887 | 0 | 18 |

- **The gaps**: 14 of the 18 were among the 74 wrong answers. Linked
  programs have gaps of the same kinds.
- **RISC-V's branches.** zlib, 74 functions with 1,746 jumps left to the
  linker, against the same code built with `-mno-relax`, where the
  assembler resolves them: the functions, their frames and their C are
  the same, but for labels' names and one cast.
- **Time**: 2.9 s on zlib, nearly all of it IDA analysing the code
  again.

### The Linux kernel

Linux 7.3 for x86-64 as Arch Linux builds it, IDA alone against the
[`linux` pass](PASSES.md#the-linux-kernel) (2026-12-25). In six modules
(sctp, overlay, fat, dm-mod, asus-wmi, r8169), with their symbols' sizes
for the truth:

| | rda 0.53.1 | with the pass |
|---|---|---|
| code in no function, of 649,688 bytes | 2,056 | 0 |
| traced functions whose C has no parameter, of 1,799 | 1,559 | 85 |

- **The 2,056 bytes** are in 42 places of 16 bytes or more: 33 where a
  static key jumps, 9 after a warning's `ud2`.
- **Static keys**: `readelf`'s relocations of eleven modules, kvm-intel's
  900 and xfs's 1,154 among them, give the same instruction, target, key
  and sense for each of the 2,388. All but one are in the C of their
  function, where it has one: that one jumps to the next instruction.
- **Ten functions of fat have C again**, three of them callers of its
  variadic `_fat_msg`. One of sctp lost it, `sctp_make_temp_asoc`: what
  it calls has another guessed prototype now.
- **Time**: 1 to 2 s a module.

The whole kernel (`vmlinux`, 84 MB, 151,829 functions) has 12,309 static
keys and 9,170 warnings with a trap. The parameters are held to its BTF,
the types it has of its own functions, in a sample of 1,500:

| | rda 0.53.1 | with the pass |
|---|---|---|
| code in no function, of 20,041,149 bytes | 243,445 | 19,890 |
| functions with as many parameters as in BTF, of 1,186 | 206 | 960 |
| functions with none that have some | 911 | 86 |
| functions with more than they have | 65 | 84 |
| functions that end in a call of `__x86_return_thunk` | 1,092 | 0 |
| functions without C | 5 | 5 |

- **Functions with a variable number of arguments**: 191 of the 199 are
  found, each with the right number named, and no other but three copies
  GCC made of such. 7 of the 8 left name some on the stack.
- **Time**: the pass adds less than the noise to an open of 8 to 9 minutes.

Linux 7.3 for AArch64 as Fedora builds it (2026-12-25) has 196 functions
with a variable number of arguments, by its BTF: 185 are found, each with
the right number named, and none that has no `...`. Six of the 11 left name
eight or more. A piece of that kernel, ext4 and every such function, 1,519
functions with C:

| | rda 0.54.0 | with the pass |
|---|---|---|
| calls with a visible format whose arguments are those it asks for | 138 of 630 | 637 of 666 |
| functions with a `...` and the right number named, of 193 | 0 | 182 |

- **The 29 calls left**: Hex-Rays counts the arguments after the named ones
  itself, and is one off in 24. None was right before.
- **Random functions**: of 10,000 by clang, none is given a wrong number.

### A kernel's own types

40 modules of the same kernel, 21,918 functions, by rda 0.55.0 and with
the [`btf` pass](PASSES.md#a-kernels-own-types) (2026-12-25):

| in the C of all of them | rda 0.55.0 | with the pass |
|---|---|---|
| members of structures, by name | 17,900 | 283,199 |
| offsets into what has no type (`*(_QWORD *)(a1 + 0x2D8)`) | 108,314 | 12,179 |
| casts to a pointer | 191,442 | 99,172 |
| functions without C | 70 | 4 |
| indexes before the start (`inode[-1].i_data`) | 158 | 4,528 |

- **What reads worse**: the last line. The kernel goes from a member to
  the structure around it (`container_of`), and Hex-Rays says that as an
  element before the pointer: the address is right, the member's name
  isn't.
- **The layouts**: all 16,705 types of the kernel that a prototype leads
  to, with 73,797 members, have the size and the places in IDA that BTF
  gives them.
- **Time**, six of them side by side: about 6 s more to open each (97 s
  for all, from 58), and 18% less to decompile them (202 s, from 246),
  nearly all of it in two.
- **The whole kernel** gets 65,268 prototypes and 8,504 types, and opens in
  640 s, from 536.
- **Warnings with a message**, 281 calls of `__WARN_trap` in four modules:
  56 had the arguments their format asks for, and 280 do since the `linux`
  pass reads it. The one left serves two warnings.
- **Misplaced structures**: in bluetooth, IDA laid them over 18 strings of
  its C. None is left.

### Raw images wrapped in an ELF

iBoot and LLB 27.2 are raw images in an ELF that declares nothing past
the last byte, so what their code keeps there is unmapped. The `bss`
pass maps it (2026-11-18):

| | iBoot | LLB |
|---|---|---|
| mapped | 641,608 bytes | 621,680 bytes |
| ADRPs in functions reaching it | 4,771 | 4,166 |
| the pass, IDA's new analysis included | 10.9 s | 11.3 s |
| functions before and after | 14,460 → 14,471 | 12,303 → 12,534 |

- **Why a run from the end**: of iBoot's 4,846 ADRPs that reach unmapped
  pages, 4,808 are in one run of 624 KB after the image, its holes 76 KB
  at most. Single pages say little: 728 of LLB's 799 have one site.
- **Why IDA's `abs` segment goes**: it gives each absolute symbol an
  8-byte slot on addresses of the BSS, so a global read as
  `BYTE2(binary_iBoot_bin_size)`.

### Go programs

IDA's golang plugin types 169 of goclient's 1,750 functions. rda reads
the other functions' parameters from their code, and the C then has them
right (2026-12-16):

![Go functions whose C has the parameters their code stores, goclient. arm64: 420 of 1,187 in plain IDA 9.5, 1,173 of 1,187 with rda's go pass. x86-64: 595 of 913 in plain IDA (231 failed), 1,080 of 1,117 with rda](img/research-go.svg)

- **Without it, wide guesses spread.** Hex-Rays guesses a function's
  parameters from the registers its code reads, up to Go's 16 (9 on
  x86-64). A caller passes every register its callee's guess takes, and
  those it never set read as its own parameters. 69 functions have 16
  parameters when decompiled in address order, 1,122 callees first.
- **Where the parameters are.** A Go function that checks its stack
  stores its register arguments before it calls `runtime.morestack`, and
  loads them back after. The stores are the register inputs, exactly:
  against DWARF on an x86-64 build, they gave the registers of 1,112 of
  the 1,117 functions that spill all of theirs (DWARF leaves out the
  other five's unnamed parameters).
- **Calls that never return.** `gopanic` and `throw` have 584 callers.
  Without a mark on the two, these ran on into other blocks' code, a sixth
  of their C (2026-12-24).
- **What is left.** A whole `find c` leaves 17 functions with 16
  parameters, 756 in plain IDA. What still widens is the runtime's:
  functions around assembly, and the system calls' wrappers without a
  stack check.

### Rust programs

A Rust program's string literals lie side by side with no NUL between
them. IDA's rust plugin makes most of them strings of their own, if it
takes the program for Rust: by the names `rust_begin_unwind` and
`rust_eh_personality`, or by the text `/rustc/` or
`.cargo/registry/src/`, which panics leave (2026-12-24).

Against rustc's own list (its LLVM IR), in rda's stripped x86-64 binary
of 7 MB, 4,219 literals of 4 characters and more:

| | IDA 9.5 |
|---|---|
| a string of its own | 3,248 |
| no string there | 826 |
| inside another, or run on into the next | 145 |

- **What it misses** is the arms of a `match`, which LLVM makes an array
  of addresses and one of lengths (enums' names in `Debug` among them),
  and most of what only code refers to.
- **The lengths in the code can't be trusted.** Of a later build's 2,051
  literals IDA had 1,419 right; the number an instruction loads beside
  the address would add 147. It is not always the length: `core` passes a
  message without arguments (`fmt::Arguments::from_str`) as `len << 1 |
  1`. 87 of the numbers read so end at a literal; 968 right literals have
  an odd length too. So no pass makes these: some would be cut wrong and
  look right. `find str` finds the text all the same, `undefined`.
- **A string's text is its item's**: read to the next NUL, 3,324 of
  ripgrep's 4,100 strings run on into the literals after them.

### Mixed boolean-arithmetic

IDA's own simplifier, gooMBA (`plugins/goomba.so`, with z3), works
headless, and makes some ordinary code worse. `VD_MBA_AUTO=1` in the
process's environment turns it on, read on each decompile;
`change_hexrays_config`, `run_plugin` and a `goomba.cfg` in a second
`IDAUSR` don't (2026-12-16).

| Source | Hex-Rays alone | With gooMBA |
|---|---|---|
| `(x ^ y) + 2 * (x & y)` | `(a2 ^ a1) + 2 * (a2 & a1)` | `a1 + a2` |
| `(x & ~y) + y` | `a2 + (a1 & (unsigned int)~a2)` | `a1 \| a2` |
| `3 * (x & y) + 2 * (x & ~y) + 2 * (~x & y) - (x ^ y) + 7 + 39 * (x \| ~x) + 39` | `(a2 ^ a1) + 3 * (a2 & a1) + 7` | `a1 + 7 + a2 + (a1 & a2)` |

On ordinary code it costs 3–5% more time. It changed none of
`sha256sum`'s 157 functions and made 6 of `xz`'s 213 worse (`a1 < 0` as
a bit test), so it is asked for, not a default.

## Searches

The first search of a kind reads or decompiles every function it may
concern. rda keeps what it read for the next:

![The first search of a kind, and the next. xref to '*($p + N)', the kernel and 9 kexts: 254 s, then 20 ms. find insn, libLLVM: 118 s, then 1.2 s. find calls --args, a firmware's 255 calls: 54–59 s, then 70 ms. find c, the kext: 36–77 s, then 30 ms. xref to STRUCT.member, 420 functions: 38 s, then 47–49 ms. find insn, the kernel and 9 kexts: 35 s, then 0.35 s. find insn and find const, one image of those: 2.9–3.2 s, then 5–10 ms](img/research-first.svg)

### Indexes and lists

`find insn` and `find const` index the code's text and operands once.

| | First | Then |
|---|---|---|
| the kext | 3.2–4.5 s | ms |
| one image of the kext set | 2.9–3.2 s | 5–10 ms |
| all its images (2.6 million instructions) | 35 s | 0.35 s |
| libLLVM | 118 s, 158 s busy | 1.2 s; both indexes in 1.7 GB |

- **Kept on disk**, they spare a new process the build: the first search
  of the kext set takes 1.7 s instead of 21.8 (`find const`), 0.9 s
  instead of 17.8 (`find insn`), IDA's start included.
- **Held through writes**: after 300 decompiles, 50 renames, 30
  prototypes and 60 data items, both were brought up to date in 0.17 s,
  line for line what a build of 36 s made.
- **`find str`**: IDA's `bin_search` over 182 MB in three encodings
  takes 5.8 s each time. Reading the memory once and keeping its runs of
  4 or more printable characters takes 6.7 s, then 0.04 s to search them
  (0.8 s for a whole `find str`).
- **Lists into a pipe** go in pages of 100, 1,000, then the rest: of
  342,908 rows of `find insn ldr` (41.5 s for all), `| head` waits for
  the first 100, 0.03 s.
- **`find calls --args`**, a trace function's 255 calls in 76 functions:
  54–59 s cold and busy, 0.07 s warm; a constant at 252 of them.
- **Switches**: in a DCP firmware 26 of 244 add a base from a register
  before their jump table, so IDA's cases are 0 to N. Put back, their
  262 values are among the labels Hex-Rays prints.

### Memory accesses

| Query | First | Then |
|---|---|---|
| a member, `AGXAccelerator.fw` (420 functions) | 38 s | 47–49 ms, any member |
| through a global, the firmware's `*(*(g + 0x441) + 4)`: 6 accesses, where `find const 0x441` gives every 0x441 | 21 s | ms |
| data at a computed address, the kext's | 0.2–1.5 s | |
| `*($p + N)`: the firmware; the kext; the kext set | 3.3 s; 5–6 s; 254 s | 0.02 s |

On the kext `*($p + 0x550)` gives 357 rows; Hex-Rays' `xref to
AGXAccelerator.fw`, the member there, lists 108, all among them.

**Why an index from another table counts up to 64.** A computed address
may reach a qword of a firmware's table from any table below: 45
accesses on its segment alone, mostly tables indexed 118 to 14,153. With
the index capped at 64, 8 are left. Bounding loops would have removed 7
of the 17 false writes, types applied to the tables 14: hence a typed
structure or array bounds its own index.

### `find c`

`find c` decompiles every function once and searches the C: 36–77 s on
the kext, then 0.03 s. All of a kernelcache database would take hours,
at about 3.4 functions a second. On an image of a dyld cache one
function never settled and held the search for 23 minutes; with 60 s at
most a function, its 3,163 took 192 s on a 16-core desktop.

**What to read first.** The instructions tell which functions' C will
hold a number. On a newer AGX kext (3,348 functions, 155 s for all),
120 offsets of its C (`+ 0x240`) and 120 other numbers, at random:

| | Read first, of 3,348 | Of the functions that match |
|---|---|---|
| an offset: operands, and accesses at it | 37 | 612 of 620 |
| another number: operands | 89 | 288 of 350 |

**A first build and a rebuild differ.** Hex-Rays guesses a function's
prototype as it decompiles it, and the next decompile of its callers, and
of the function itself, uses the guess. Making again the C a change shows
in, for up to three rounds, settles nearly all of it. Functions whose C
differs from a rebuild's:

| | The AGX kext, 2,715 | The DCP kext, 1,034 | `zstd`, x86-64, 132 |
|---|---|---|---|
| callers made again | 43 | 11 | 18 |
| the function itself too | 5 | 1 | 2 |
| decompiles, callers alone | 3,051 | 1,365 | 170 |
| decompiles, both | 4,069 | 1,668 | 285 |

- Unsettled, 149 of the AGX kext's differ.
- 33 of the 43, 10 of the 11 and 17 of the 18 had changed their own
  prototype in their last decompile. What changed in it doesn't tell
  which: of 66 functions with an argument from `unsigned int` to `int`,
  one's C differed.
- On an x86-64 program each round of callers makes about half a
  function's C match a rebuild per decompile (0.61, 0.53, 0.47), so the
  three stay.
- C read back from disk isn't settled again: doing so made 1,596 of the
  kext's functions again after 30 `dec`, 108 s.
- **A write's C**: a prototype, two renames and an argument's made 24
  functions' C again in 5 s, rather than all in 44 s, and the lines
  showing them were a full rebuild's.

**The C's size.** Plain C is 15–20% smaller than numbered lines, and
lean rows take `fn ls` on the kext from 716 KB to 254 KB. A right margin
of 200 gives 6.4% fewer lines, each call on one. Four fold rules took a
firmware's 59,924 lines to 58,986.

## Databases

### What counts as work

What `rda export` writes, `rda rm` and `rda prune` keep, so taking IDA's
or the kernel's names for a person's keeps databases nobody worked in.
Exports of 97 real databases (2026-12-22):

| | rda 0.44 | rda 0.45 |
|---|---|---|
| names | 33,397 | 1,125 |
| prototypes | 379 | 209 |
| databases with no work | 24 | 54 |

- The 32,272 names 0.45 no longer counts are kernel symbols in 50
  thinned kexts, given before rda recorded who gave them. Each equals
  the symbol its kernelcache has at that address (a stub's, that of the
  address it jumps to).
- One untouched kext loaded beside a kernel opened by itself counted
  13,282 functions, 32,542 names and 743 types, as the kernel's baseline
  was the copy's. Now nothing differs.
- An export takes 2.2 s on the kext, 7 s on the kext set. IDA's own list
  of patched bytes there holds the loader's 704,555.

### Diffing

How `diff prog`'s matcher (`crates/common`) does beside BinDiff 8, on
stripped programs neither was tuned on. The symbols that name one
function on each side are the truth. *Found*: those of them matched
right. *Wrong*: matches the truth has with another function.

| Pair | Truth | BinDiff 8: found, wrong | rda: found, wrong |
|---|---|---|---|
| Lua 5.4.0 and 5.4.7 (gcc, x86-64) | 653 | 0.916, 56 | 0.986, 3 |
| Lua 5.3.6 and 5.4.7 (gcc) | 550 | 0.746, 154 | 0.938, 3 |
| Lua 5.4.7, by gcc and by clang | 626 | 0.677, 203 | 0.558, 4 |
| SQLite 3.45.1 and 3.48.0 (clang) | 1,765 | 0.956, 71 | 0.998, 2 |
| ninja 1.10.2 and 1.12.1 (C++) | 360 | 0.837, 28 | 0.886, 2 |

The programs were compiled again for rda's column, so a function or two
differ. On more of Apple's kexts, read by Ghidra: [gd's
research](https://github.com/hitori-chan/gd/blob/main/docs/RESEARCH.md#matching-two-builds).

- **Across compilers** BinDiff finds more, and one in three of its
  matches there is wrong.
- **Two kernelcaches' databases** (macOS 14.8.3 and 27.3, the kernel and
  9 kexts of each: 32,089 and 37,048 functions). Without their symbols,
  class names and vtables 87 % of the 15,932 functions known on both
  sides are found, and 476 of 27,606 matches are wrong. AGXG15C alone,
  2,715 and 3,352 functions: 88 %, 63 of 2,135 wrong. With the symbols
  2,271 of its functions have a match.
- **The time**, on a busy machine: 33 s for AGXG15C (BinDiff: 79 s), 291 s
  for all (BinDiff 805 s, for 27,000 functions each). The pairs above take
  3 to 16 s.
- **What counts as changed**: every bit of some 14,000 instructions
  flipped, one at a time (x86, ARM, Thumb, AArch64; 398,000 flips). The
  hash changes whenever Capstone's text does, but for a part of an
  address. A Lua moved to another base has no changed function.
- **A kext by itself has a lopsided call graph**, since its calls into
  the kernel go nowhere: diff databases made from kernelcaches.
- **Two kernelcaches from the files** (`diff images`), on a busy machine:

  | | macOS 14.8.3 and 15.3 | 15.3 and 27.3 |
  |---|---|---|
  | images in both | 358 | 341 |
  | functions in them, here and there | 197,848, 207,777 | 202,876, 240,648 |
  | functions of the first without a match | 6,578 | 15,141 |
  | by symbol, code and place alone | 11,483 | 27,134 |
  | the same of the kernel's 22,000 | 298 (3,591) | 2,300 (11,200) |
  | time, memory | 8 to 11 s, 1.3 GB | 9 to 13 s, 1.5 GB |

  - Half the symbols both builds have hidden, in the kernel and seven
    kexts of three pairs of releases: 82 % (IO80211Family) to 100 % of the
    functions they name are found, and at most 0.4 % of an image's matches
    are contradicted by one. The kernel with no symbol at all: 89 to
    91 %, and 0.3 %.
  - 11,554 of the 61,534 functions that changed from 14.8.3 to 15.3 differ
    in numbers alone, a source line's most often.
  - From macOS 27.2 to 27.3, 89 images differ and 266 have the same code;
    none of the 98 with the same UUID is listed.
  - What each instruction writes, checked against Capstone on 14.1
    million: alike but for what Capstone lists as written by `CMP` and
    `TST`, and leaves out of atomics and `ADDS`.
- **A pair's matches kept**: `diff prog` again takes 0.04 s.

## IDA and ida-nexus inside

What both do that their documentation doesn't say is in [IDA
notes](IDA.md).

### What a call costs

One call from a fresh client takes 2.7 ms in Rust with std only, 74–83
ms in Python (interpreter start), 125 ms with `import ida_nexus`. A warm
`execute_python` takes 0.6 ms, a decompile 32 ms.

### What an IDA process takes

About 150 MB and twice its `.i64`; with an index of the code, more:

| `.i64` | The process's own memory | With an index |
|---|---|---|
| 17 MB | 102 MB | 140 MB |
| 74 MB | 244 MB | 354 MB |
| 240 MB | 525 MB | 891 MB |

A session over a dyld cache's images had 13 up at once and 7.7 GB
swapped on a 16 GB machine; the next start took over 120 s.

### ida-nexus deadlocks on an interrupt as a call ends

A cancel or a deadline that meets the end of a call leaves the worker's
main thread waiting on a lock it holds itself.

**Seen** 2026-11-13: a worker stopped answering mid-session and stayed
up for 5 hours, its main thread in a futex wait, every request blocked.
**Reproduced** with background builds and loops of `dec` and `rda py`
killed by `timeout` at random: wedged after 6 minutes.

ida-nexus stops an operation at its deadline, or on `/cancel_operation`,
with `_interrupt_active`, which holds the runtime's `_active_lock` while
it injects `_OperationInterrupt` into the main thread
(`PyThreadState_SetAsyncExc`):

```mermaid
sequenceDiagram
    participant X as a cancel (_interrupt_active)
    participant L as _active_lock
    participant M as IDA's main thread
    X->>L: holds it
    Note over M: the call returns
    M->>L: waits for it (call_function's finally)
    X->>M: injects _OperationInterrupt
    X->>L: lets it go
    L-->>M: taken: __enter__ returns
    Note over M: the async exception is raised here,<br/>before the with block: the lock stays held
    M->>L: except _OperationInterrupt takes it again
    Note over M,L: the main thread waits on itself
```

CPython raises a pending async exception right after a C call returns,
here the lock's `__enter__`, before the `with` block is entered (Python
3.14.10: held after 200 of 200 rounds). A later cancel then holds
`_activity` while it waits, and leases stop opening.

- **Deterministic**: `_interrupt_active` called 50 ms into an operation,
  the cancel event's `set()` slowed to 0.3 s, the code returning at 100
  ms. It wedges every time; with rda's `guard.py`, 0 of 3
  (`tests/e2e/worker.rs`).
- **Patched** in ida-nexus itself, as reported: it injects only while
  the call's code runs. With rda's guard off, the reproduction wedged
  the stock worker and not the patched one, nor did 304 calls in 5
  minutes that ended next to their deadline.
- [Reported](https://github.com/HexRaysSA/ida-nexus/issues/94) with a fix
  on 2026-12-24; no release has one as of 0.15.0.

## QA

Four scripts ([how to run
them](../CONTRIBUTING.md#qa-on-real-binaries)) hold rda to gd's answers
on the same kext, to what `llvm-objdump` reads in the same code, to what
this page measured of a kernelcache, and to a dyld cache's database that
has all of libobjc's data.

**Against gd** (`tests/qa/kext.py`; rda 0.24, gd 0.8 on Ghidra 12.2,
2026-10-30):

| Check | Result |
|---|---|
| functions | gd 2,713, rda 2,715, 2,713 in both; the differences: Ghidra leaving code out of a function (2), IDA having one Ghidra lacks (1), a lone BRK (1) |
| calls to 150 sampled functions | 138 equal; IDA linking a tail call through a table to every getter, Ghidra to one (8); Ghidra resolving a computed call (4) |
| `dis` bytes and `mem read` equal, `dec` without a failure | 75 of 75, 50 of 50, 150 of 150 |
| C++ checks | 15 of 15 (again at 0.33) |
| virtual calls of 43 methods | 43 equal |

Again on the driver of the base chip (`AGXG15G_1483`, 1.3 MB; rda 0.57,
gd 0.14, 2026-12-26): gd has 3,055 functions, rda 3,057, 3,055 in both;
the calls to 143 of 150 functions are equal, the other 7 differ in ways
the script explains; the virtual calls of 41 methods are all equal.

**A kernelcache** (`tests/qa/kc.py`): 9 of 9 (0.33, 2026-11-18). **A
dyld cache** (`tests/qa/dsc.py`): 10 of 10.

**Against `llvm-objdump`** (0.49.0, the AGX kext by itself, 2026-12-23):
its instructions, searched by a script, and rda's answers.

| Check | Result |
|---|---|
| direct calls of 200 functions, 3,156 sites | all, and no other |
| 60 constants, 416 sites | all; at 33 the constant is half of a value two instructions make, and rda finds the whole |
| `*($p + N)`, 300 offsets, 2,566 sites | 2 missing; at 33 rda has another offset, from where the pointer really came (a stack slot holds `this + 0x458`) |
| the 47,304 loads and stores not through SP | 98.9% have an origin: an address, or a pointer and an offset; 1.0% are listed with `base` `unknown` |

`tests/qa/llvm.py` asks the same of a sample, and whether each call is in
the C. It passes on the kext (two builds), its image in a kernelcache, a
display firmware and a system library's image from a dyld cache. Up to
1% of the accesses may be missing, and 2% of the callees: Hex-Rays never
prints a C++ exception's handler.

**Speed.** One command in a fresh process takes 5 ms (median). On the
kext set, warm:

| Query | Time |
|---|---|
| `xref to` a method | 6–13 ms (`OSObject::release`, 6,173 references: 125 ms) |
| `cg callers` | 7 ms |
| `dec` | 5–30 ms |
| `fn ls --count` | 20 ms |

`rda open` takes 15–17 s on the kext: analysis, passes and save. Every
pass run again takes 9.3 s there (0.32, 2026-11-15). Of the kext set's
124 s, `types` takes 13.3 s, `virtual` 12.1, `noreturn` 5.1, `split`
4.2, `calls` 3.9 and `comments` 3.2; `dispatch`, `rodata`, `slots` and
`strings` take under 0.9 s each.
