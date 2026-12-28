# IDA notes

What IDA 9.5 and ida-nexus 0.15 do that their documentation doesn't say,
found while writing rda. Check a signature in `$IDADIR/python/ida_*.py`.
[Architecture](ARCHITECTURE.md) says how rda uses them. The files named
here are in `python/rda/`.

- [The API](#the-api): [editing without the GUI](#editing-without-the-gui)
- [The database file](#the-database-file)
- [Hex-Rays](#hex-rays): [options and undo](#options-and-undo),
  [prototypes and calls](#prototypes-and-calls), [structures](#structures),
  [microcode](#microcode)
- [Types and names](#types-and-names)
- [Binaries](#binaries): [functions and
  segments](#functions-and-segments), [x86](#x86), [object
  files](#object-files), [arm64e and
  kernelcaches](#arm64e-and-kernelcaches), [dyld shared
  caches](#dyld-shared-caches)
- [ida-nexus's protocol](#ida-nexuss-protocol)

## The API

- **Deprecated in 9.5**: `getseg`, `getnseg`, `get_segm_name`,
  `get_func`, `getn_func`, `idautils.Functions`, `reanalyze_function`,
  `update_func`. `ida.py` has the replacements.
- **Shapes that surprise**: `segment_info_t` has `get_type()` and
  `get_name()`, no `.type`. `tinfo_t.get_udm(i)` returns a tuple
  (iterate `udt_type_data_t`). `netnode(name, 0, False)` for a missing
  name has the index `BADNODE`.
- **A string's length.** `idc.get_strlit_contents(ea, -1)` reads on to
  the next NUL, past the end of the item: use the item's.
- **Patches.** A byte patched back to its original value is no longer
  "patched". IDA's undo reverts netnode writes too.
- **Code read again** (`patch.py`) loses more than its bytes, and
  `giveback.py` gives that back:
  - `del_items` takes the names and types that IDA gave by itself
    (`main`), and leaves people's.
  - An instruction that nothing decodes at a function's start stays until
    someone looks at its line, which drops the function.
  - A jump into the middle of an instruction leaves that one, but for two
    that IDA shows as one (`ADRL`): those it undoes, and with them the
    function they start.
  - A switch keeps the cases it had: `del_switch_info` first.
  - A part of a function that `remove_func_tail_ea` takes may be made
    again at once, smaller; and `add_func` fails where another function
    has a part.
  - The analysis makes a function at a call's target once: the kernel's
    node `0xFF00000000000023` has a 1 by the address then, and none is made
    there again (`fact.unmake`).
  - `ev_undefine` (`IDP_Hooks`) tells of each item before it goes; of a
    switch, no event does.
- **A stack frame made anew** (`frames.py`):
  - A function's saved registers are variables in its C until
    `ida_idp._processor_t.analyze_prolog`. Hex-Rays does it too, and
    writes a switch's comments again.
  - Hex-Rays says "function frame is wrong" of an empty frame, and of one
    whose return address isn't as long as `FUNC_FAR` says.
  - `delete_frame_members_ea` takes only members that are in the range
    whole, and a member can't go where another is, or has its name.
  - A member of a `udt_type_data_t` is freed with it: iterate while it
    lives.
- **Where the stack is** (`recover/outlined.py`): on ARM, IDA works it out
  anew at the start of each basic block, from the function's own
  instructions alone, and takes every call for one that leaves the stack
  where it was. A change given by hand (`add_user_stkpnt`) stays, but the
  next block goes back; so it is given at the start of each.
- **Hex-Rays changes the callers** of a function it decompiles: whether
  that returns spreads to them, and stays (`func_noret_changed`); the
  arguments get comments with their types, and a number given to a
  pointer is shown as an address.
- **`FUNC_NORET` stays** on a function whose prototype no longer says
  `__noreturn`, and so do its callers, cut off behind the call.
- **A thunk's prototype** that IDA copies from where it jumps has that
  one's flags: of `main` or an import it reads as a person's
  (`is_userti`).
- **`apply_tinfo`** on a function also writes comments on the arguments of
  its calls; `ida_nalt.set_tinfo` doesn't. `guess_tinfo` knows the
  prototype of a mangled name and of `main`; of others it guesses from the
  stack.
- **Relocations.** `ida_fixup.patch_fixup_value` writes any processor's
  instruction again for a new target, and no hook hears of it. A
  register's value IDA worked out before stays until
  `ida_regfinder.invalidate_regfinder_cache`.
- IDA raises `ValueError` for a structure it can't lay out with a member
  more.
- **`xrefblk_t` is one object** that moves on: a list of the references it
  yields (`ida.refs_to`) is the last one over and over. Take `x.frm` as they
  come.

### Editing without the GUI

Each edit was checked to survive a save and a reopen.

| Need | How |
|---|---|
| local variables | `rename_lvar` (25 ms), `modify_user_lvar_info(ea, MLI_TYPE, …)`; names shift when the prototype changes |
| prototypes | `apply_cdecl(…, TINFO_DEFINITE)`, under 0.4 ms |
| structures from a map of members | `struct __fixed(0x1E58) X { __at(0x1F0) T *f; };` through `idc_parse_types`, or `create_udt` + `set_fixed_struct` + `add_udm` |
| undo | `create_undo_point`, `perform_undo`, `perform_redo`: 0.2 ms; in memory only |
| snapshots | `take_database_snapshot` fails headless; `save_database(copy)` takes 51 ms |
| decompiled line → address | the `\x01(` anchors index `cf.treeitems`; the other way `cf.get_eamap()` |
| an item's line | reading the anchors once: 0.23 s for 40 functions, where `cf.find_item_coords` takes 157 s |
| member xrefs | `HO_COPY_XREFS_TO_IDB`: a whole-kext decompile (217 s) gives 190 xrefs to one member |
| ida-domain 0.5.1 | mangled names only in `get_by_name`, `get_signature` None, half the bulk speed |

## The database file

The `.i64` starts with `IDA2` and ends with a CRC32 IDA checks. The
sections' sizes are u64s: id0 at 0x21, id1 at 0x29, nam at 0x31, seg at
0x39, til at 0x41, id2 at 0x49; the data starts at 0xED. The id0
B-tree's header page holds "B-tree v2" at offset 19, and `isTreeOpen` at
18.

- An idalib session closed without a save leaves no `.i64`.
- While open, IDA holds an exclusive `flock` on the `.id0`.
- A corrupt file can end the process ("FATAL ERROR") with the reason
  only in the `-L` log.
- A database without its [root node](ARCHITECTURE.md#saves) works while
  it is open, and opens no more once saved.
- IDA cuts a netnode's values at 1,024 bytes; a blob has no limit.

## Hex-Rays

- **What a decompile changes**: its frame's members, an operand's type,
  data the code reads, `gcc_va_list` on x64, AArch64's NEON and SVE
  types on a database's first; and after it, analysis it queues.
- **Copied calls.** Hex-Rays may copy a call into the branches before
  it, each at an address of its branch. `find_reg_value_info` gives a
  value per path.
- **gooMBA** runs on a decompile when `VD_MBA_AUTO` is set in the
  process's environment (`decomp._mba`;
  [measured](RESEARCH.md#mixed-boolean-arithmetic)). Its C is decompiled
  with `DECOMP_NO_CACHE`, the kept C marked dirty first
  (`mark_cfunc_dirty`), so nothing else sees it.

### Options and undo

- **Options are per process** (`change_hexrays_config`): rda sets
  `DEFAULT_RADIX`, `ARG_HINTS_MODE`, `RIGHT_MARGIN` and `MAX_FUNCSIZE`,
  but not in a GUI. An undo takes them back.
- **An undo takes back local types Hex-Rays still uses**: those it added
  as it decompiled since the write (`int32x4_t`, from Apple's type
  library). It goes on using them by number, and every function that
  needs one fails with INTERR 50098 until the process restarts. rda puts
  them back under their numbers after an undo or a redo
  (`hooks.put_back`); IDA's redo still works after it.
- **An undo can bring back C Hex-Rays kept** from when the undo point
  was made, where `clear_cached_cfuncs` doesn't reach it. A plain
  `decompile` then returns that C whatever changed since; only
  `DECOMP_NO_CACHE` makes it anew. rda empties the cache before each
  undo point (`edit.point`).

### Prototypes and calls

- **Every decompile saves a guessed prototype** (`ti_changed`, not
  `is_userti`). A caller decompiled after takes its parameters as they
  are; Hex-Rays starts a function from its own guess and adds the
  registers a call in it needs.
- **A guessed prototype with `...`** is lost once Hex-Rays decompiles the
  function: it keeps one marked as a person's (`set_userti`) alone. It
  finds by itself that a function takes a variable number of arguments
  only where that keeps SSE registers.
- **A decompile of an import's stub** gives it a prototype without the
  `...` of its function, and every call through it then lacks the arguments
  after the named ones.
- **A guessed `void` return** is taken as it is; `__int64` lets Hex-Rays
  find the return. A tail-call thunk's arguments come from its callee's,
  once that is decompiled.
- **An argument retyped in Hex-Rays** is a saved-variable setting the
  prototype doesn't show.
- **A demangled prototype** is applied only when IDA knows every type in
  it. A pointer to a declared-only structure reads as a number, and one
  by value makes `get_func_details` fail (`GTD_NO_ARGLOCS` reads it):
  define it, even empty.
- **A call to an address renamed with a mangled name** is typed from
  that name.

### Structures

- **Classes.** Hex-Rays maps a base's members through `struct __cppobj D
  : B`, and reads `this->__vftable` as `D_vtbl` by D's name. Without a
  `D_vtbl` (an abstract D) it reads B's, and a slot past B's prints as
  `__vftable[1].x`: such a class keeps a structure of its own. In a
  kernelcache IDA derives the classes' structures itself.
- **Members.** A bitfield's `cexpr_t.m` is its bit offset, a union
  member's its index (`memref_byteoff()`, `memref_bitoff()`).

### Microcode

As it is first made (`MMAT_GENERATED`, `micro/`) it has each access as
an `ldx` or `stx` with its instruction's address, a few ms a function;
later stages drop loads nothing uses. In it:

- **A switch's jump** isn't linked to its cases.
- **Left out** is code after a call that never returns, or that only an
  exception reaches. `gen_microcode` takes those ranges by themselves,
  and names their start (`loc_…`) in the database: rda takes the name
  back.
- **The first block** has no instructions that make the frame (`push`,
  `sub rsp, 0x28`), so a slot's place is right only by IDA's stack
  pointer (`get_spd`) at each instruction.
- **Accesses that differ from the instruction's**: x86's `movss` to
  memory has a load the instruction doesn't do, and IDA's `CF_USE` is
  wrong about it too. Atomics are calls of helpers (`__strex`),
  PowerPC's with the address in two integers. PowerPC's vector loads and
  stores are `ext` instructions without operands. An instruction may
  have no microcode at all (AVX-512's compares into a mask), or have the
  memory it touches in the call of a helper with another size
  (`LDREXD`), or none (a prefetch, with a load).
- **Addresses.** One in two halves is `low.2(&g)` and `high.2(&g)`; a
  small distance between two (`MOV R2, #(g - table)`) comes as the
  address of whatever lies at that number, and only the operand's
  `refinfo_t.base` says it is none. An address below 4 GB is in a 4-byte
  register.
- **ARM's `POP {…,PC}`** is an `icall`, and so is a switch's jump in a
  function that has made no frame: `get_switch_info` tells.
- **`build_def_list(…).reg`** points into the list: kept without it, IDA
  crashes.

## Types and names

- **`parse_decl`** drops the parameters' names from a prototype without
  a name: parse it named. In a function pointer it drops them named or
  not, so `export` writes an import's type as a prototype.
- **A name that isn't C's** parses in backquotes, whatever is in it, with
  `PT_QUOTED_NAMES` or `HTI_QUOTED_NAMES`. `PRTYPE_QUOTE_NAMES` prints
  them so, all but a plain `ns::Name`: `parse_decl` takes that bare,
  `parse_decls` doesn't.
- **A comment behind a member** (`int b; /**< its */`) goes to every
  member before it on the line that has none: one member a line.
- **`struct x;`** keeps an `x` that has members; `union x;` replaces it.
- **A virtual table's mark** (`struct /*VFT*/ x`) is printed and not read
  back: `udt_type_data_t.set_vftable`.
- **A `__fixed(N)` structure** needs `__at` on every member, and IDA
  gives no reason.
- **A prototype types what its calls pass** (`AF_REGARG`): IDA looks for
  what sets each argument, and lays the structure on the variable it finds
  there. For a call at the end of a function whose argument is still the
  function's own, that is what the code before it, reached another way, had
  in the register: a string becomes a `struct sock`, and those behind it
  with it. In an object file a number may be taken for an address as well.
  `changing_ti` comes while what was there is whole.
- **A type renamed** with `tinfo_t.rename_type` keeps its references.
- **`create_udt` empties the `udt_type_data_t`** it is given, whether it
  takes it or not, and lays the members out anew unless `set_fixed` was
  called: read the offsets back.
- **An enum's constant belongs to the newest enum** that has one of its
  name: IDA takes it out of the older, and says nothing.
- **A `__fixed` structure with a bit field ends IDA** (a crash) once a
  prototype passes it by value: `struct __fixed(4) s { __at(0,0) unsigned
  a : 4; };`, then `void f(struct s x);`.
- **A union that has a size and no members** is refused.
- **The demangler** spells template arguments without spaces
  (`Stack<A,B>`).
- **Names are kept verbatim**, with their `<` and `>`; in an `.i64` made
  before 9.5 they are `_`. IDA appends `_0` to a name another address
  holds (`SN_FORCE`), and Hex-Rays leaves the suffix out.

## Binaries

### Functions and segments

- **Functions run together**: a branch to code that isn't a function yet
  makes it the function's own, and the code between too. `add_func` of
  the higher one first keeps the branch a tail call (`funcs.make`).
- **Code nothing refers to** often stays without a function, or bytes, in a
  program without an unwind table (the [`uncalled`
  pass](PASSES.md#functions-nothing-calls)). `add_func` refuses some with a
  `syscall` in it unless given the end. On PowerPC IDA puts the zeros
  behind a function and the next one's first instructions in one array,
  even once that is a function, which is then gone.
- **Outlined code** (`FUNC_OUTLINE`): IDA marks it by a Mach-O's name for
  it, `_OUTLINED_FUNCTION_1`, not by an ELF's, which has no `_` in front.
  Hex-Rays has it in place in the C of its callers. One that ends with a
  jump into its caller gives "too complex function"; with one to where no
  function is, the caller's C ends there.
- **The registers an instruction reads** (`ph_get_reg_accesses`): on ARM64
  that leaves out `msr`'s, and the second of `braa x16, x17`.
- **Whether code goes on** from an instruction, `CF_STOP` says of x86's and
  RISC-V's alone. ARM's condition is in `insn.segpref`, 14 for none, and a
  Thumb `IT`'s only on instructions IDA made; PowerPC's `blr` is a `b`
  that `is_ret_insn` is true of. `is_indirect_jump_insn` is true of
  ARM64's `TBNZ` and MIPS's `jr $ra` too.
- **`__TEXT` is executable**, its strings too, and an object file's
  every segment is `rwx`. Whether a pointer is to code is its target's
  flags, not the segment's.
- **An address has one name**, so of an ELF's two symbols there IDA has
  one: `__stop___jump_table` is where the kernel's next table starts.
- **A jump goes on** where `add_cref` says so (`fl_F`) only until IDA
  analyses it again. A user's reference (`XREF_USER`) stays, and Hex-Rays
  ends a block at any instruction with one.
- **An ELF's absolute symbols** get an `abs` segment after the image,
  each an 8-byte slot at an address of IDA's choice: in a raw image
  wrapped in an ELF, the BSS (the [`bss`
  pass](PASSES.md#segments-and-memory)).
- **A number that is no address may have a reference**: in a library or an
  object file a structure's offset may be some variable's address too
  (`mov eax, [rdi+18040h]`, RISC-V's `lui a1, 3`). There an address has a
  relocation, or counts from the instruction (`micro.plain`); only a
  program always loaded at one place has it as a plain number.

### x86

- **`add rax, 403940h` has no reference**: IDA makes one of an address
  in a `mov`, a `lea` or a `cmp`, and leaves this one a number. 32-bit
  position-independent code counts from the global offset table,
  sometimes with no reference either (`lea esi, [ebp+90Ch]`).
- **Code ends at a `ud2` and a `ud1`**, a Linux warning's too, which it
  goes on after. arm64's `brk` doesn't end it, but Hex-Rays takes all three
  for the end.
- **`call __fentry__`** is a call like any other to Hex-Rays: the C of a
  traced function has no parameters, and reads registers never set.
- **A function that is one jump takes its target's name**, and an object
  file's `__x86_return_thunk` is `__imp___x86_return_thunk` from then on.
  Hex-Rays knows that return by its name: without it, no function returns
  a value. The names change back only once the function is deleted.
- **`is_basic_block_end`** is true before any address something refers to,
  data in the middle of a block too.
- **`call __x86_indirect_thunk_rcx`** gets a second reference, to what IDA
  finds `rcx` may hold. In a table of a kernel module's that may be a
  number, and the reference goes into the middle of some function.
- **`66 90`**, a `nop` of two bytes, is `xchg ax, ax`.

### PowerPC

- **Vector instructions** are read as AltiVec's, unless the file's
  `.PPC.EMB.apuinfo` lists the SPE, an e500's. GCC writes that section
  and Clang doesn't: of Clang's `-mspe` code the disassembly is wrong and
  the C empty, without a word.
- **In a big-endian 64-bit file** `name` is a function's descriptor in
  `.opd`, and its code is `.name`.
- **The linker's stubs** in a library are functions without a name, and
  a call through one has no reference to what it calls.

### Object files

- **None of RISC-V's jump relocations is applied** (`R_RISCV_BRANCH`,
  `JAL`, `RVC_BRANCH`, `RVC_JUMP`), and IDA says nothing: a branch goes
  to itself, where the compiler left it to the linker (`-mrelax`, the
  default). Those of addresses and of data are.
- **RISC-V gets no GOT**: `ld a0, sym`, a load of the variable's
  address, reads as a load of its value.
- **Undefined symbols are 8 bytes apart**, so `theirs+0x10` is another
  one's address. IDA refers to `theirs` all the same, and keeps the
  offset in the operand, but on AArch64 and RISC-V the C has the
  variable that lies there: the [`relocs` pass](PASSES.md#object-files)
  moves them apart.
- **`R_X86_64_PC64` isn't applied**, and IDA says nothing: a static
  key's address in a kernel module's `__jump_table`.
- **An array in their segment** is taken apart again by the next
  analysis, unless its element is what the code reads at its start.

### arm64e and kernelcaches

- **Authenticated pointers**: IDA writes a chained fixup's target over
  the word as linked, so its discriminator (bits 32–47) is gone from the
  bytes. The input file has them all in 0.1 s; `get_original_qword`
  takes 19 µs a slot. A kext taken out of a kernelcache has none left.
- **Vtables**: in a kernelcache IDA names a vtable's address point
  (`Class::vtable`) and types it, so its slots' references come from
  there, whatever slot holds the function (`xrefs._slots`).
- **Comments and types come late**: decompiling copies types from the
  `xnu_7195_m1` type library, and IDA keeps adding comments on arguments
  (`; this`) after the passes. Its analysis can run between rda's slices
  and move every revision, so caches must not reset mid-scan.
- **A class's size** is in the `kalloc_type` view its `operator new`
  uses (name at +0x10, `kt_size` at +0x2c: `cxx/sizes.py`).

### Dyld shared caches

- **Regions load whole**: any part of the cache no image covers (4 KB or
  more), once something refers to it, at four bytes more for each byte.
  Segments deleted later don't make the database smaller.
- **A method list's flags** say what its offsets count from: 0x40000000
  the selectors' and 0x20000000 the types' from a base in the table
  before `__OBJC_RO`, else from themselves.
- **Selector stubs** set `x1` to the selector's string; a Mach-O's load
  it from the reference.

## ida-nexus's protocol

It isn't documented. Read at 9 (0.13); 10 (0.14) keeps it, and 11 (0.15)
adds a call for its clients' reference pages.

- **Registry**: `$IDA_NEXUS_STATE_DIR`, else `$IDAUSR/nexus`, else
  `~/.idapro/nexus`; `instances/<pid>-<hex>.json` (`backend`, `pid`,
  `port`, `token`, `idb_path`, `idb_key` = sha256(realpath)[:16],
  `managed`). A record is alive while its owner holds a `flock` on
  `<record>.lock` and `GET /health` returns the same identity.
- **HTTP**: 127.0.0.1, a bearer token. `Host` must be `127.0.0.1:<port>`
  or `localhost:<port>`; any `Origin` or `Sec-Fetch-Site` is refused.
- **Spawn**: `ida-nexus worker <input> --managed --record-suffix <hex>
  --lease-grace 20 --auto-analysis` under `setsid`; ready in 1.0 s for a
  new database, 0.6–0.8 s to reopen, before the analysis ends.
- **Leases**: `GET /health?sse=1&lease_id&keepalive&idle_timeout`,
  `POST /release_lease`. The last one released decides the worker's
  fate. A dead client is noticed in 5–10 s and its operation cancelled.
- **RPC**: `POST /execute_python {code, lease_id, operation_id, timeout,
  flush_database}`; `/cancel_operation` (6 ms), `/save_database`,
  `/shutdown_database`. Bodies go up to 4 MiB. The timeout covers
  execution, not the wait for the lock. A result that isn't JSON fails
  after the code ran, so a retry repeats its writes.
- **SIGTERM**'s handler is Python, on the main thread: a worker stuck in
  native code never runs it.
- **A second worker** on a held `.i64` fails without harming the first;
  a GUI without the nexus plugin shows as `in_use`.
- **It can [hang for
  good](RESEARCH.md#ida-nexus-deadlocks-on-an-interrupt-as-a-call-ends)**
  when a cancel or a deadline meets the end of a call.
