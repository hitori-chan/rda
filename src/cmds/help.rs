//! `rda help [COMMAND…|TOPIC]`: a command's help, or a short syntax
//! reference. Colored like `--help` when stdout is a terminal.

use std::io::IsTerminal;

use clap::builder::StyledStr;

use crate::cli::{STYLES, command};
use crate::error::{Error, Result};

/// Syntax references: (name, body). In bodies `*x*` is a heading,
/// `` `x` `` a literal, and a tab starts a line's second column (aligned
/// across the lines around it).
const TOPICS: &[(&str, &str)] = &[
    (
        "targets",
        "\
*Addresses and names,* anywhere a command takes ADDR or FUNC:
  `fffffe0007c4e0b0`, `0x401000`	hex; bare: digits, or 6+ hex digits
  `AGXFirmware::bootFirmware`	a name as rda prints it
  `OSObject::release(int)`	an overload, by its parameters
  `__ZN3Foo3barEv`	a mangled name
  `agxk_page_shift`	a C symbol as the C prints it (`_agxk_page_shift`)
  `sub_401000`, `off_…`, `FUN_…`	IDA's made-up names, Ghidra's too
  `__const`, `HEADER`	a segment
  `main+0x2c`, `main-8`	any of these plus or minus an offset
  `'\"power-gate\"'`	the string with exactly that text
  `sub_2C8E0`, `0x2c8e0`	a read: the address with these low bits
  `-4398046445516`	$((…))'s number past 2^63: fffffc0000010034
  `-[Cls save:]`, `+[Cls new]`	an Objective-C method (a leading - is no flag)

Every `loc` rda prints goes back in. A read takes the first function
whose name contains the text when nothing matches exactly, and says so;
a write needs an exact target and lists the close names on a miss.
Bare digits are hex: add with rda (`fffffc0000010034+0x18`), since a
shell's `$((…))` prints decimal.

*Methods, slots and members,* in `xref to` (methods: `cg callers` too):
  `AGXFirmware::bootFirmware`	a method no function has (pure virtual)
  `AGXFirmware::vtable+0x1a0`	the calls through slot 0x190
  `AGXAccelerator.fw`	a structure's member: its reads and writes
  `'*(g_pb + 0x7a8)'`	memory a global points to: reads, writes
  `'*(*(g + 0x10) + 4)'`	through more pointers; casts as dec prints them
  `'g[0x2D*$k + 0x50]'`	a field of every element of the table g
  `'*($p + 0x280)'`	that offset from any pointer
  `--all`	accesses at any index too, and the references of
  	an ELF's headers and a Go program's tables

*Selectors,* in `xref to`, `find calls`, `cg callers`: sends, any receiver's
  `save:`, `reset`	a selector (one without arguments: one sent here)
  `-[Cls save:]`	a method: its selector's sends (Cls need not be here)

*Types:* C type strings: `int`, `char *`, `uint32_t[4]`, `Ring<Entry> *`

*Other side* (`diff --vs`): an alias, a binary or an .i64
",
    ),
    (
        "filter",
        "\
*Usage:* `-f` 'EXPR'   on any command that prints rows

*Expressions:*
  `field OP value`	OP: = != > >= < <= ~ !~ ^ $ =~
  `field IN [a, b]`	membership
  `field EXISTS`	also EMPTY, NULL; a field alone means EXISTS
  `A AND B`, `A OR B`	also && and ||; `NOT A` or !A; parentheses group;
  	-f A -f B is A AND B

*Operators:*
  `=  !=`	exact, case-sensitive; on lists: any element / none
  `>  >=  <  <=`	numbers, and addresses: address >= 0x401000
  `~  ^  $`	contains / starts with / ends with, any case
  `!~`	does not contain
  `=~`	regular expression, any case; unquoted too: name =~ ^AGX(Fw|Fx)_

*Other list options:*
  `--fields a,b`	keep these columns, in this order; -a,b drops them
  `--sort a,-b`	sort by a, then b descending
  `--limit N`	at most N rows, 0 for all; default: 100 on a
  	terminal, all in a pipe
  `--count`	print the number of rows

*Examples:*
  rda fn ls -f 'size > 200 AND name ~ crypt' --sort -size
  rda xref to Foo::vtable+0x10 -f 'kind = call' --fields from,loc
  rda diff prog --vs old -f changed
",
    ),
    (
        "formats",
        "\
*Default:* a table on a terminal, compact rows in a pipe; `dis` prints
assembly and `dec` C in both. `-o` or `--json` picks one command's; the
`format` setting every command's (`rda cfg set format jsonl` for scripts
that parse JSON, `--local` for this workspace):

  `table`	aligned columns; one object prints as key-value lines
  `compact`	a row a line: address, name, (size), value bare; the rest key=value
  `json`	one JSON document (`--json`)
  `jsonl`	one JSON object per line
  `csv`, `tsv`	with a header row
  `ids`	the first column (address or name) only
  `tree`	cg rows nested under their caller or callee
  `c`, `asm`	dec and dis text

*Numbers:* addresses fffffe0007c4e0b0, offsets and values 0x…, sizes and
counts decimal. Rows leave out empty fields.

*stderr* carries only notes that change what an answer means (a guess, a
cut list, what it cannot see): don't discard it. `-q` drops them, but
not the note that a list was cut.
",
    ),
    (
        "workspace",
        "\
*.rda.toml,* in the working directory or a parent: the databases by alias,
the default, and settings. *.rda.local.toml* beside it takes the same keys,
read on top. `rda open` and `rda use` write .rda.toml, or .rda.local.toml
when git tracks .rda.toml (or it exists); `rda -d FILE CMD` and
`rda open FILE --no-alias` leave both alone.

  `[db]`
  `default = \"kext\"`	the database without -d
  `kext = \"kexts/AGXG15C_1483.macho\"`	a binary: its database is in rda's store
  `old = \"/data/old.macho.i64\"`	an .i64, used where it is
  `AGXG15C = { kernelcache = \"kc.km\", kext = \"com.apple.AGXG15C\" }`
  	a kernelcache's kext with the kernel and its libraries
  `gpu = { kernelcache = \"kc.km\", kext = [\"com.apple.A\", \"com.apple.B\"] }`
  `z = { dyld_cache = \"dyld_shared_cache_arm64e\", image = \"/usr/lib/libz.dylib\" }`
  	a dyld shared cache's image, by install path

Paths are relative to the file. Settings go above `[db]`
(`limit = 200`; `rda cfg` lists them). `scripts_dir = \"tools/rda\"`
names the workspace's script directory: `rda py -F NAME` runs NAME(.py)
from it, and Python code imports from it.

*Fold rules:* dec shows the lines of an inlined idiom as one line, and
its header line counts them (`dec --raw`: every line).

  `[[fold]]`
  `name = \"lock\"`
  `match = \"\"\"`	C as dec prints it; spacing doesn't matter
  `$t = cur_thread;`	`$x`: an expression, the same where it recurs
  `cas(&$lock, $_, $t);`	`$_`: any expression; `...`: any statements
  `\"\"\"`	a match spans whole lines
  `replace = \"LOCK(&$lock);\"`	the line it becomes (empty: none)
  `db = [\"firmware\"]`	the aliases it is for (`*`, `?`); none: all

*Databases:*
  `rda ls [--all]`	size, last save, open in IDA (--all: the whole store)
  `rda open FILE`	a database, by an alias (the default when there is none)
  `rda open ALIAS`	again: analysis, the passes a newer rda added
  `rda use DB`	the default
  `rda rm DB…`	delete ones rda made (kept while they hold work: --force)
  `rda prune`	what nothing needs, once you say yes (--gone, --unused N)
",
    ),
    (
        "py",
        "\
*Usage:* rda py 'CODE' | rda py -F FILE | rda py - <<'EOF' …   (stdin)

Runs Python in the database's IDA process. In scope: `idc`, `idautils`,
`idaapi` and the `ida_*` modules, and rda's helpers:

  `resolve(t)`	a target (rda help targets) → its address
  `func(t)`	the entry of the function holding it
  `addr(ea)`, `hx(v)`	'fffffe0007c4e0b0', '0x10'
  `loc(ea)`	'name+0xoff'
  `qualified(ea)`	the name as rda prints it
  `row(d)`	d without its empty fields
  `functions()`, `segments()`	entry points, segments
  `args`	the words after `--` (sys.argv[1:] too)
  `rda`	rda's modules (`rda.names.demangle(s)`, …)

*The C++ model,* `rda.cxx.current()`:
  `.vtables`	each with `.cls`, `.start`, `.entries`
  `.sites`	virtual calls: `.call`, `.slot`, `.disc`
  `.name(site)`	the method its discriminator names (`.method`)
  `.targets(site, decl)`	the functions it may reach

The last line's value is the answer: a list of dicts prints as rows (so
-f, --fields and -o apply), a dict as one object, anything else as text.
print() goes to stdout. An error names the code's line; a name that isn't
there gets the names near it, with what they take. Changes stay in IDA
until `rda save`.

*Example:*
  rda py '[row({\"name\": qualified(f)}) for f in functions()]' --limit 5
",
    ),
];

pub fn help(topic: &[String]) -> Result<String> {
    if topic.is_empty() {
        return Ok(paint(&command().render_help()));
    }
    if let [name] = topic
        && let Some((_, body)) = TOPICS.iter().find(|t| t.0 == name)
    {
        return Ok(paint(&styled(body)));
    }
    let mut cmd = command();
    cmd.build(); // subcommands' usage reads `rda fn ls`
    let mut cur = &mut cmd;
    for t in topic {
        let Some(c) = cur.find_subcommand_mut(t) else {
            let names: Vec<&str> = TOPICS.iter().map(|t| t.0).collect();
            return Err(Error::Usage(format!(
                "no command or topic '{}' (topics: {})",
                topic.join(" "),
                names.join(", ")
            )));
        };
        cur = c;
    }
    Ok(paint(&cur.render_help()))
}

/// `*heading*` → header style, `` `literal` `` → literal style; the
/// second columns of adjacent lines aligned.
fn styled(body: &str) -> StyledStr {
    let (head, lit) = (STYLES.get_header(), STYLES.get_literal());
    // as printed: markup gone, a `*` inside a literal kept
    let plain_width = |t: &str| {
        let mut open: Option<char> = None;
        t.chars()
            .filter(|&c| match (c, open) {
                ('*' | '`', None) => {
                    open = Some(c);
                    false
                }
                (c, Some(o)) if c == o => {
                    open = None;
                    false
                }
                _ => true,
            })
            .count()
    };
    let lines: Vec<&str> = body.split('\n').collect();
    let mut aligned = Vec::with_capacity(lines.len());
    let mut i = 0;
    while i < lines.len() {
        if !lines[i].contains('\t') {
            aligned.push(lines[i].to_string());
            i += 1;
            continue;
        }
        let run: Vec<(&str, &str)> = lines[i..]
            .iter()
            .take_while(|l| l.contains('\t'))
            .filter_map(|l| l.split_once('\t'))
            .collect();
        let w = run.iter().map(|(a, _)| plain_width(a)).max().unwrap_or(0);
        for (a, b) in &run {
            aligned.push(format!("{a}{}  {b}", " ".repeat(w - plain_width(a))));
        }
        i += run.len();
    }
    let mut out = String::new();
    let mut open: Option<char> = None;
    for c in aligned.join("\n").chars() {
        match (c, open) {
            ('*', None) => {
                out.push_str(&head.render().to_string());
                open = Some('*');
            }
            ('`', None) => {
                out.push_str(&lit.render().to_string());
                open = Some('`');
            }
            (c, Some(o)) if c == o => {
                out.push_str(&head.render_reset().to_string());
                open = None;
            }
            (c, _) => out.push(c),
        }
    }
    StyledStr::from(out)
}

/// Colors when stdout is a terminal that takes them, as clap decides for
/// `--help`: `NO_COLOR` and `TERM=dumb` turn them off, `CLICOLOR_FORCE`
/// on.
fn paint(text: &StyledStr) -> String {
    let set = |k: &str| std::env::var_os(k).is_some_and(|v| !v.is_empty() && v != "0");
    let color = set("CLICOLOR_FORCE")
        || (!set("NO_COLOR")
            && std::env::var("TERM").is_ok_and(|t| t != "dumb")
            && std::io::stdout().is_terminal());
    if color {
        text.ansi().to_string()
    } else {
        text.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn topics_render_plain_without_markup() {
        for (name, body) in TOPICS {
            let plain = styled(body).to_string();
            assert!(!plain.contains('`'), "{name}: {plain}");
            assert!(
                !plain.lines().any(|l| l.starts_with('*')),
                "{name}: {plain}"
            );
            assert!(!plain.contains('\t'), "{name}: {plain}");
            assert!(plain.lines().all(|l| l.chars().count() <= 80), "{name}");
        }
    }

    #[test]
    fn topics_and_commands() {
        assert!(help(&["filter".into()]).unwrap().contains("EXISTS"));
        let h = help(&["fn".into(), "ls".into()]).unwrap();
        assert!(h.contains("Usage: rda fn ls"), "{h}");
        assert!(help(&["no-such".into()]).is_err());
    }
}
