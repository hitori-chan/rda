# Syntax

What rda's commands share: how they take a target, a filter and a type,
and the formats they print. [Commands](COMMANDS.md) has each command's
own options and fields, and `rda help targets|filter|formats` prints a
short form of this page.

- [Global options](#global-options)
- [Targets](#targets), with [memory, slots and
  selectors](#memory-slots-and-selectors); [types](#types)
- [List options](#list-options), with [patterns](#patterns);
  [filters](#filters)
- [Output formats](#output-formats)
- [Exit codes](#exit-codes)

## Global options

These work anywhere on the line:

| Option | Meaning |
|---|---|
| `-d DB`, `--db DB` | the database: an alias of the workspace, a binary or an `.i64`; without it, the workspace's default. Another workspace's alias, or a database's name in rda's store, works when it names one alone (not in `rm` and `use`) |
| `-o FORMAT`, `--format FORMAT` | the [output format](#output-formats); `--json` is `-o json` |
| `--timeout SECS` | the command's time in IDA, 100 by default ([Timeouts](USAGE.md#timeouts)) |
| `-q`, `--quiet` | no notes on stderr, but those saying that a list was cut or that recovery passes run first |
| `-v`, `--verbose` | timings, and notes in full |

In every command:

- **Required values are positional**: `rda sym rename ADDR NAME`.
- **`-n N`** is how many to produce (instructions, values); **`--limit
  N`** caps the rows of any command that prints them ([List
  options](#list-options)).
- **OTHER**, the other side of a comparison, is a database as `-d` takes
  it.
- **A mistyped subcommand**, or a flag the command doesn't take, gets
  the command that does it. Another tool's word for a command that reads
  runs rda's (`rda decompile F`: `rda dec F`), with a note.

## Targets

Anywhere a command takes ADDR or FUNC:

| Form | Example |
|---|---|
| hex | `fffffe0007c4e0b0`, `0x401000`, `1000` (bare: digits, or 6+ hex digits). As rda prints one, it is always the address, whatever has that name |
| a name as rda prints it | `AGXFirmware::bootFirmware`, `Foo::vtable` |
| any of these plus or minus an offset | `main+0x2c`, `AGXFoo::vtable+0x10`, `main-8` (no `0x`: decimal) |
| an overload, by its parameters | `OSObject::release(int)`, `OSObject::release()` |
| a mangled name | `__ZN11AGXFirmware12bootFirmwareEv` |
| a C symbol as the C prints it | `agxk_page_shift` for `_agxk_page_shift`; `F` for `F [clone]` or `F.3237` |
| IDA's and Ghidra's made-up names | `sub_401000`, `off_…` (after a rename too); `FUN_401000`, `DAT_…` |
| a string, by its text | `'"power-gate"'` (the double quotes are part of it) |
| an Objective-C method | `'-[Cls save:]'`, `'+[Cls new]'` |
| a segment | `__const`, `HEADER` |

- **Near misses.** When nothing matches exactly, a read takes the first
  function whose name contains the text, with a note. A write changes
  nothing and lists the close names.
- **A firmware's address without its high bits** (`0x2c8e0`,
  `sub_2C8E0`), as other tools and logs print it, is taken by a read for
  the mapped address it ends in, with a note. A write is refused.
- **Shell arithmetic.** Bare digits are hex, and a shell's `$((…))`
  prints decimal: add with rda (`fffffc0000010034+0x18`). A negative
  number is taken for the address past 2^63 it stands for.

### Memory, slots and selectors

`xref to` also takes these ([the memory
forms](GUIDE.md#find-what-reads-and-writes-memory) are in the Guide).
Methods and selectors work in `find calls` and `cg callers` too, slots in
`find calls`:

| Form | Means |
|---|---|
| `AGXFirmware::bootFirmware` | a method no function has (pure virtual) |
| `AGXFirmware::vtable+0x1a0` | the calls through a vtable slot (here slot 0x190) |
| `AGXAccelerator.fw` | a structure's member: its reads and writes |
| `'*(g_pb + 0x7a8)'`, `'*(*(g + 0x10) + 4)'` | memory a global points to, casts as `dec` prints them |
| `'g[0x2D*$k + 0x50]'` | a member of every element of the table `g` |
| `'*($p + 0x280)'` | that offset from any pointer |
| `save:`, `initWithName:size:` | an Objective-C selector: its message sends |
| `reset` | a selector without arguments, when the database sends it and no name is `reset` |
| `'-[Cls save:]'` | a method: the sends of its selector, whatever the receiver |

## Types

Type arguments are C: `int`, `char *`, `uint32_t[4]`, `AGXFirmware *`.
Names of C++ and Go work as they are (`geo::Circle *`, `main.Hello`,
`void (*)(Ring<A, B> *)`), template arguments in any spacing. Any other
name goes in backquotes: `` '`(anonymous namespace)::Impl` *' ``, in
single quotes for the shell.

## List options

Every command that prints rows takes these:

| Option | Meaning |
|---|---|
| `-f EXPR`, `--filter EXPR` | keep the rows matching EXPR ([Filters](#filters)); `-f` again ANDs |
| `--fields a,b` | these fields, in this order; `--fields -a,b` drops them |
| `--sort a,-b` | sort by `a`, then by `b` descending |
| `--limit N` | at most N rows, 0 for all (default: 100 on a terminal, all in a pipe) |
| `--count` | print how many rows there are |

A list over the database that is cut on a terminal ends with a line
saying so. The `limit` [setting](USAGE.md#settings), once set, cuts it
in a pipe too. A list of what you asked for (a function's instructions
or accesses, the addresses given, a class's slots) shows all of it. A
sort or a count sees every row.

### Patterns

`ls [PATTERN]` keeps the rows whose name (a string's value, a comment's
text) contains PATTERN, in any case (`-i` is accepted).

- In a name, `*` is any text (`fn ls 'AGX*Queue'`).
- A PATTERN written as a regular expression is one (`fn ls
  '^AGX(Fw|Fender)'`, `str ls 'timeout|retry'`): it has `|`, a leading
  `^`, a trailing `$`, `(?`, `.*`, `.+`, `\`, `?`, `+` or a `[…]` class.
  An Objective-C method, a C++ operator and a `$` inside a name stay
  text.

## Filters

`-f 'field OP value'`, combined with `AND` (`&&`), `OR` (`||`), `NOT`
(`!`) and parentheses, in any case.

| Operator | Meaning |
|---|---|
| `=`, `!=` | exact, case-sensitive; on a list, any element / none |
| `>`, `>=`, `<`, `<=` | numbers, and addresses: `address >= fffffe0008e00000` |
| `~`, `^`, `$` | contains, starts with, ends with, any case |
| `!~` | does not contain |
| `=~` | a regular expression, any case; quotes optional |
| `IN [a, b]`, `IN (a, b)` | equal to one of these; on a list, any element |
| `EXISTS`, `EMPTY`, `NULL` | presence; a field alone means `EXISTS` (`-f changed`) |

```sh
rda str ls -f "value =~ '^https?://'" --count
rda xref to F -f 'NOT maybe' --fields loc -o ids
rda class slots AGXArmFirmware -f 'slot = 0x1A0'
```

- A `0x…` literal compares as a number (`slot = 0x1A0` matches `0x1a0`).
  Quoted, it is text and must match exactly.
- A regular expression without quotes ends where `AND` or `OR` begins
  another condition: `name =~ ^a|^b or size > 100` is two.
- A filter or a sort naming a field no row has says so on stderr. Both
  see fields a row leaves out (`function` in `xref` rows).
- Some are applied in IDA, so what they leave out is not searched at
  all: `kind` in `find const`; `image` in a cache's scans; `function` in
  `find const`, `find insn`, `find sysreg`, `find c`, `find calls
  --args` and `xref to` a table's records.

## Output formats

The default is a table on a terminal (one object as `key  value` lines),
and compact rows in a pipe. `dis` and `dec` print assembly and C in
both. `-o FORMAT` picks one command's format, and the `format`
[setting](USAGE.md#settings) every command's.

| Format | Prints |
|---|---|
| `table` | aligned columns; long text clipped to the terminal |
| `compact` | a row a line: its address, name, (size) and value bare, the rest `key=value`; `no results` when there are none. A text that would read as more of these is in quotes |
| `json`, `jsonl` | one JSON document; one JSON object per line |
| `csv`, `tsv` | with a header row |
| `ids` | the first column (address or name) only, one a line; a list field one item a line (`fn get F --fields inside -o ids`) |
| `tree` | `cg` rows nested under their caller or callee |
| `c`, `asm` | `dec` and `dis` text |

- **Numbers.** Addresses are hex with no prefix and at least 8 digits.
  Offsets and values are `0x…`; sizes and counts are decimal.
- **Lean rows.** A field that would be null, empty, false or its default
  is left out: no `noret` means the function returns. `xref` and `find`
  rows with a `loc` (`main+0x12`) leave out the `function` it names;
  `--fields from,function` adds it.
- **Names** are demangled and qualified; `mangled` has the other form.
- **`image`**: in a kernelcache's or a dyld cache's database, every row
  with an address says which kext or image it is in.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | success, empty results included |
| 1 | an error |
| 2 | a usage error |
| 3 | the IDA process or the transport to it |
| 4 | something needed is missing (IDA, ida-nexus, `llvm-mc`) |
| 130 | interrupted |
