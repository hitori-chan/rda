# Plan

As of 2026-12-26 (rda 0.58.0).

**What rda is for sets what goes in it.** It is a command line for IDA:
it asks IDA, and prints what IDA knows in a form a shell can use. It is
no other decompiler:

- C that reads badly is IDA's to improve, or a plugin's.
- A [recovery pass](PASSES.md) earns its place where an answer would be
  wrong or missing without it (a call to a virtual method that `xref to`
  doesn't list), not where the C would only read better.
- What runs or emulates the program is another tool's.

## Next

In this order:

1. **Functions nothing refers to where no prologue tells one** (MIPS,
   PowerPC, RISC-V, Thumb), which IDA leaves out: found by where they lie,
   reading whole from the end of one function to the next, as
   [gd](../README.md#also-try) does.
2. **`xref to` data from the part GCC splits off a function**
   (`f.cold`), through a register the rest set: read with what the
   registers hold at the jump there. Now the access is only under
   `*($p + N)`, its base "on entry".

ida-nexus's
[deadlock](RESEARCH.md#ida-nexus-deadlocks-on-an-interrupt-as-a-call-ends)
is [reported](https://github.com/HexRaysSA/ida-nexus/issues/94). Another
client's operation can still wedge an IDA process: `guard.py` covers
rda's calls alone, and goes once a release has the fix.

## When someone needs it

- **Parameters left over at a call through a pointer.** Without a
  prototype such a call takes whatever the argument registers hold, and
  what the function didn't set itself seems a parameter: up to 4 of 100
  functions ([measured](RESEARCH.md#parameters-nobody-gave)). A direct
  caller that doesn't set the register either would tell.
- **A call through a pointer whose first value is a stub** that ignores
  its arguments (a library's allocator before it is set) has none in the
  C: Hex-Rays gives the pointer the stub's type.
- **`find const` for a value RISC-V or PowerPC makes in two
  instructions** (`lui`, then `addi` or a load): it finds neither the
  value nor a note of it.
- **The structure around a member** (the kernel's `container_of`): the C
  has [an element before the pointer](PASSES.md#a-kernels-own-types),
  and its member's name is a wrong one. IDA has pointers that know their
  distance (`__shifted`); which structure it is shows in what the result
  is passed as.
- **The registers a traced Linux function saves**: in 23 of the 123 in
  the `fat` module the C starts with `v46 = v16;` for each, since IDA
  looks for a prologue before the `call __fentry__` and not behind it.
- **Static keys and warnings of a 32-bit ARM or MIPS kernel**, whose
  tables hold whole addresses: a note says they aren't read.
- **The callers of a function in a PowerPC library**: they call it
  through the linker's stub, and neither `xref to` nor the C says whose
  that is.
- **A `switch` in a function nothing refers to**, on x86-64 without an
  unwind table. IDA makes each case a function, and leaves out the one
  with the `switch`; its jump (`ff 24`) and the table's address say whose
  they are.
- **A `switch` without a check of its value**, in 32-bit ARM code (not
  Thumb) and on MIPS: `default: __builtin_unreachable()`, Rust's `match`
  on an enumeration. IDA doesn't find the table: `dec` shows
  `__asm { LDR PC, [R2,R0,LSL#2] }` alone, and the cases are other
  functions'. On x86, AArch64, Thumb and RISC-V it does. The table ends
  at the next symbol, or at the first entry that is no code of this
  function.
- **`xref to` data in a MIPS object file of position-independent code**,
  its addresses from the global offset table: `%lo(symbol)` is read as
  an index, and some of a table's accesses are missing. Without such
  code (`-mno-abicalls`) they are right.
- **Two dyld caches compared image by image**, as `diff images` does
  kernelcaches, since an OS update changes its frameworks too: `dsc.rs`
  maps an address to its subcache's bytes, the files mapped rather than
  read.

## Declined

| Asked for | Why not |
|---|---|
| `rda emu`: a function run in Unicorn | another tool's work; `mem read --file-bytes` and `rda py` give a harness its segments and imports |
| Go interface calls by method, Swift's witnesses and vtable slots | the C would read better, but no answer was seen to be wrong without them |
| Rust functions tagged with their crates | a label, not a correction; `find str` with `xref to` reads the panic locations |
| a query language (SQL), an MCP server | calls take 5 ms, so the shell is the join; an MCP server costs context and memory even unused |
| ida-domain as rda's Python API | slower and incomplete, and one more API whose names are [guessed wrong](https://github.com/HexRaysSA/ida-nexus/pull/72) |
| notes on stdout | stdout is the answer, for a program to read; `2>&1` gives both |
| an output cap | a cut goes unseen in `\| grep`, and a cap [cost one user more tokens](https://github.com/HexRaysSA/ida-nexus/issues/55) than it saved |
| a pass making the Rust literals IDA leaves out | the number beside an address is its length or [twice that and one](RESEARCH.md#rust-programs); nothing says which, and `find str` finds the text |
| `rda help agents` | `rda --help` and `rda help COMMAND` say the same to everyone |
| shorter rows (template arguments, `image=` left out) | they are little of the output, and a shortened name is no target |
| `find c` taking a regular expression unasked | C is full of `\|`, `*` and `[`; `--regex` stays explicit |
| `dec` making the function it is asked for | a read doesn't write; `dec`'s tip gives the `rda fn create` |
| a jump-table reader | Hex-Rays reads them once the function is whole |
| a poll's timeout and mask as fields of `fn mem` | `cond` prints them, and a bound is rarely a constant |
| asm-rs for `patch asm` | it has no pointer authentication instructions; llvm-mc does |
| `find str`'s memory text kept on disk | reading it takes 0.4 s, as long as reading it back |
| `info` counting functions that hold others' entries | a second per 12,000 functions; `fn get` and `dec` say it of the one asked for |
| `xref to` with several members of one structure | a further member costs only the functions it alone is in |
| virtual calls left to IDA 9.5 | a standalone kext gets none from IDA |
