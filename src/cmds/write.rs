//! Writes: names, functions, types, local variables, comments, undo. Each
//! prints the object as it is after the change.

use serde_json::{Value as Json, json};

use super::{args, exported, list, object};
use crate::app::App;
use crate::cli::{CmtCmd, FnCmd, LvarCmd, SymCmd, TypeCmd};
use crate::error::{Error, Result};
use crate::hex;
use crate::render::{self, Format};
use crate::session::{self, Session};

/// Rows a write returns, or its one object.
fn reply(app: &App, v: &Json) -> Result<String> {
    if let Some(rows) = v.get("rows").and_then(Json::as_array) {
        return render::render(rows, app.format(None)?);
    }
    object(app, &v["data"])
}

pub fn sym(app: &App, s: &Session, c: &SymCmd) -> Result<String> {
    match c {
        SymCmd::Rename { target, name } => {
            let r = s.call("sym_rename", json!({"target": target, "name": name}), None)?;
            reply(app, &r.value)
        }
        SymCmd::Rm { target } => {
            let r = s.call("sym_rm", json!({"target": target}), None)?;
            reply(app, &r.value)
        }
        _ => unreachable!("reads are cmds::read's"),
    }
}

/// `sym copy OTHER`: the addresses this database uses in other images
/// (`ext_…`: calls, stubs' GOT cells, inherited vtable slots), named as
/// OTHER names them: a database of those images, or a kernelcache file
/// (its symbol tables, read here: no database of it needed).
pub fn sym_copy(app: &App, sessions: &mut super::Sessions, other: &str) -> Result<String> {
    let here = app.db()?;
    let file = app.cwd.join(other);
    let kernelcache = app.ws.alias(other).is_none() && crate::kc::loader(&file).is_some();
    if !kernelcache && app.resolve(other)?.idb == here.idb {
        return Err(Error::Usage(format!(
            "sym copy {other}: OTHER is this database; it is a database that holds the images this one uses (a kernelcache's), or a kernelcache file"
        )));
    }
    let wanted = sessions
        .get_db(app, &here)?
        .call("sym_ext", json!({"named": true}), None)?
        .value["data"]["addresses"]
        .take();
    let addrs: Vec<&str> = wanted
        .as_array()
        .map_or_default(|a| a.iter().filter_map(Json::as_str).collect());
    let names = if addrs.is_empty() {
        json!({}) // the stubs of addresses named already, still
    } else if kernelcache {
        let eas: Vec<u64> = addrs
            .iter()
            .filter_map(|a| u64::from_str_radix(a, 16).ok())
            .collect();
        let found = crate::kc::symbols(&file, &eas)?;
        Json::Object(
            addrs
                .iter()
                .filter_map(|a| {
                    let ea = u64::from_str_radix(a, 16).ok()?;
                    Some(((*a).to_string(), json!(found.get(&ea)?)))
                })
                .collect(),
        )
    } else {
        let there = app.resolve(other)?;
        sessions
            .get_db(app, &there)?
            .call("sym_names", json!({"addresses": wanted}), None)?
            .value["data"]
            .take()
    };
    let r = sessions.get_db(app, &here)?.call(
        "sym_copy",
        json!({"names": names, "from": other}),
        None,
    )?;
    reply(app, &r.value)
}

pub fn func(app: &App, s: &Session, c: &FnCmd) -> Result<String> {
    match c {
        FnCmd::Create { targets, end } => {
            let targets = super::read::stdin_targets(targets, "fn create", "addresses")?;
            if end.is_some() && targets.len() > 1 {
                return Err(Error::Usage(
                    "fn create --end ADDR: the end of one function; without it IDA finds each one's".into(),
                ));
            }
            let r = s.call("fn_create", json!({"targets": targets, "end": end}), None)?;
            reply(app, &r.value)
        }
        FnCmd::Rm { target } => {
            let r = s.call("fn_rm", json!({"target": target}), None)?;
            reply(app, &r.value)
        }
        _ => unreachable!("reads are cmds::read's"),
    }
}

pub fn lvar(app: &App, s: &Session, c: &LvarCmd) -> Result<String> {
    match c {
        LvarCmd::Ls { target, q } => list(
            app,
            s,
            "lvar_ls",
            args([("target", json!(target))]),
            q,
            None,
            Some("name"),
            false,
            None,
        ),
        LvarCmd::Rename { target, var, name } => {
            let r = s.call(
                "lvar_rename",
                json!({"target": target, "var": var, "name": name}),
                None,
            )?;
            reply(app, &r.value)
        }
        LvarCmd::Retype {
            target,
            var,
            r#type,
        } => {
            let r = s.call(
                "lvar_retype",
                json!({"target": target, "var": var, "type": r#type}),
                None,
            )?;
            reply(app, &r.value)
        }
        LvarCmd::Cmt { target, var, text } => {
            let r = s.call(
                "lvar_cmt",
                json!({"target": target, "var": var, "text": text}),
                None,
            )?;
            reply(app, &r.value)
        }
    }
}

pub fn types(app: &App, s: &Session, c: &TypeCmd) -> Result<String> {
    match c {
        TypeCmd::Ls { pattern, q } => list(
            app,
            s,
            "type_ls",
            args([]),
            q,
            pattern.as_deref(),
            Some("name"),
            true,
            None,
        ),
        TypeCmd::Get { targets } => {
            let r = s.call("type_get", json!({"targets": targets}), None)?;
            let rows = r.value["rows"].as_array().cloned().unwrap_or_default();
            render::render(&rows, app.format(Some(Format::C))?)
        }
        TypeCmd::Create { c, file } => {
            let text = super::input_text(
                c.as_deref(),
                file.as_deref(),
                "type create takes C declarations, -F FILE, or the C on stdin (-)",
            )?;
            let r = s.call("type_create", json!({"c": text}), None)?;
            reply(app, &r.value)
        }
        TypeCmd::Rm { targets } => {
            let r = s.call("type_rm", json!({"targets": targets}), None)?;
            reply(app, &r.value)
        }
        TypeCmd::Field {
            r#struct,
            offset,
            name,
            r#type,
            rm,
        } => {
            let r = s.call(
                "type_field",
                json!({"struct": r#struct, "offset": offset, "name": name, "type": r#type, "rm": rm}),
                None,
            )?;
            render::render(
                std::slice::from_ref(&r.value["data"]),
                app.format(Some(Format::C))?,
            )
        }
        TypeCmd::Apply { target, r#type } => {
            let r = s.call(
                "type_apply",
                json!({"target": target, "type": r#type}),
                None,
            )?;
            reply(app, &r.value)
        }
    }
}

pub fn cmt(app: &App, s: &Session, c: &CmtCmd) -> Result<String> {
    match c {
        CmtCmd::Ls { pattern, all, q } => list(
            app,
            s,
            "cmt_ls",
            args([("all", json!(all))]),
            q,
            pattern.as_deref(),
            Some("text"),
            true,
            None,
        ),
        CmtCmd::Set { target, text, kind } => {
            let r = s.call(
                "cmt_set",
                json!({"target": target, "text": text, "kind": kind}),
                None,
            )?;
            reply(app, &r.value)
        }
        CmtCmd::Rm { target, kind } => {
            let r = s.call("cmt_rm", json!({"target": target, "kind": kind}), None)?;
            reply(app, &r.value)
        }
    }
}

pub fn tag(app: &App, s: &Session, c: &crate::cli::TagCmd) -> Result<String> {
    use crate::cli::TagCmd;
    match c {
        TagCmd::Add { target, tags } => {
            let r = s.call("tag_add", json!({"target": target, "tags": tags}), None)?;
            reply(app, &r.value)
        }
        TagCmd::Rm { target, tags } => {
            let r = s.call("tag_rm", json!({"target": target, "tags": tags}), None)?;
            reply(app, &r.value)
        }
        TagCmd::Ls { tag, q } => list(
            app,
            s,
            "tag_ls",
            args([("tag", json!(tag))]),
            q,
            None,
            None,
            true,
            None,
        ),
    }
}

pub fn patch(app: &App, s: &Session, c: &crate::cli::PatchCmd) -> Result<String> {
    use crate::cli::PatchCmd;
    match c {
        PatchCmd::Bytes { target, hex } => {
            let r = s.call("patch_bytes", json!({"target": target, "hex": hex}), None)?;
            reply(app, &r.value)
        }
        PatchCmd::Nop { target, num } => {
            let r = s.call("patch_nop", json!({"target": target, "num": num}), None)?;
            reply(app, &r.value)
        }
        PatchCmd::Asm { target, code } => {
            let r = s.call("patch_asm", json!({"target": target, "code": code}), None)?;
            let Some(a) = r.value["data"].get("assemble") else {
                return reply(app, &r.value);
            };
            let lines: Vec<&str> = a["lines"]
                .as_array()
                .map_or_default(|l| l.iter().filter_map(Json::as_str).collect());
            let head = a["head"].as_u64().map_or(0, |n| n as usize);
            let triple = a["triple"].as_str().unwrap_or_default();
            let hex = llvm_mc(app, triple, &lines, head, code)?;
            let r = s.call(
                "patch_asm",
                json!({"target": target, "code": code, "hex": hex}),
                None,
            )?;
            reply(app, &r.value)
        }
        PatchCmd::Ls { q } => list(app, s, "patch_ls", args([]), q, None, None, true, None),
        PatchCmd::Rm { target, len } => {
            let r = s.call("patch_rm", json!({"target": target, "len": len}), None)?;
            reply(app, &r.value)
        }
        PatchCmd::Export { out, input } => patch_export(app, s, out, input.as_deref()),
    }
}

/// A copy of the input with the patched bytes written at their file
/// offsets.
fn patch_export(
    app: &App,
    s: &Session,
    out: &std::path::Path,
    input: Option<&std::path::Path>,
) -> Result<String> {
    use std::os::unix::fs::MetadataExt;
    let r = s.call("patch_runs", json!({}), None)?;
    let d = &r.value["data"];
    let parts = d["parts"].as_array().cloned().unwrap_or_default();
    let ida_input = d["input"].as_str().map(std::path::PathBuf::from);
    let is_idb = |p: &std::path::Path| p.extension().is_some_and(|e| e == "i64" || e == "idb");
    let src = match input {
        Some(p) => app.cwd.join(p),
        None => [Some(s.db.source.clone()), ida_input]
            .into_iter()
            .flatten()
            .find(|p| p.is_file() && !is_idb(p))
            .ok_or_else(|| {
                Error::Usage(
                    "the binary this database was made from is not here: --input FILE".into(),
                )
            })?,
    };
    let out = app.cwd.join(out);
    let file = |p: &std::path::Path| p.metadata().ok().map(|m| (m.dev(), m.ino()));
    let same = |a: &std::path::Path, b: &std::path::Path| file(a).is_some() && file(a) == file(b);
    if same(&src, &out) || same(&s.db.input, &out) {
        return Err(Error::Usage(format!(
            "--out {} is the input: write a copy elsewhere",
            out.display()
        )));
    }
    if src != s.db.source && d["sha256"].as_str() != Some(crate::store::sha256_of(&src)?.as_str()) {
        session::note(
            app.cli.quiet,
            &format!(
                "{} is not the file this database was made from: the patches are at the same offsets, \
                 over whatever it has there",
                src.display()
            ),
        );
    }
    let outside: Vec<&str> = parts
        .iter()
        .filter(|r| r["file_offset"].as_i64().is_none_or(|o| o < 0))
        .filter_map(|r| r["address"].as_str())
        .collect();
    if !outside.is_empty() {
        return Err(Error::Usage(format!(
            "patched bytes at {} are in no part of the file (a segment IDA made): `rda patch rm` them first",
            outside.join(", ")
        )));
    }
    let failed = |p: &std::path::Path, e| Error::Other(format!("{}: {e}", p.display()));
    let mut image = std::fs::read(&src).map_err(|e| failed(&src, e))?;
    let mut bytes = 0;
    for r in &parts {
        let off =
            usize::try_from(r["file_offset"].as_u64().unwrap_or_default()).unwrap_or(usize::MAX);
        let b = hex::decode(r["bytes"].as_str().unwrap_or_default())
            .map_err(|e| Error::Other(format!("patch bytes: {e}")))?;
        let there = off
            .checked_add(b.len())
            .and_then(|end| image.get_mut(off..end));
        let Some(there) = there else {
            return Err(Error::Other(format!(
                "{} ends before the patch at {}: it is not the file this database was made from",
                src.display(),
                r["address"].as_str().unwrap_or("?")
            )));
        };
        there.copy_from_slice(&b);
        bytes += b.len();
    }
    std::fs::write(&out, image).map_err(|e| failed(&out, e))?;
    if let Ok(m) = src.metadata() {
        use std::os::unix::fs::PermissionsExt;
        // a program still runs, and the next export can write over this one
        let mode = m.permissions().mode() | 0o200;
        let _ = std::fs::set_permissions(&out, std::fs::Permissions::from_mode(mode));
    }
    Ok(super::message(
        app,
        &format!(
            "wrote {} ({}, {bytes} bytes, from {})",
            out.display(),
            match d["runs"].as_u64() {
                Some(1) => "1 patch".into(),
                n => format!("{} patches", n.unwrap_or_default()),
            },
            src.display()
        ),
    ))
}

/// Instructions as llvm-mc encodes them, in hex: `lines`, one each after
/// the first `head`, which are directives. An error names the instruction
/// of CODE. AArch64's have their targets as offsets; x86's have them from a
/// label, so the length of each is settled in an object file.
fn llvm_mc(app: &App, triple: &str, lines: &[&str], head: usize, code: &str) -> Result<String> {
    use std::io::Write as _;
    use std::process::{Command, Stdio};
    // CODE's instructions as patch.instructions splits them
    let given: Vec<String> = code
        .split([';', '\n'])
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();
    let prog = app.config.text("patch.llvm_mc");
    let x86 = triple.starts_with("x86");
    let of = if x86 { "x86" } else { triple };
    let mut child = Command::new(&prog)
        .arg(format!("-triple={triple}"))
        .args(if x86 {
            &["-x86-asm-syntax=intel", "-filetype=obj"][..]
        } else {
            &[
                "-mcpu=apple-m4",
                "-mattr=+mte,+sve2,+sme2",
                "-show-encoding",
            ]
        })
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            Error::NoIda(format!(
                "cannot run {prog}: {e} (install llvm, or `rda cfg set patch.llvm_mc PATH`)"
            ))
        })?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all((lines.join("\n") + "\n").as_bytes());
    }
    let out = child
        .wait_with_output()
        .map_err(|e| Error::Other(format!("{prog}: {e}")))?;
    let err = String::from_utf8_lossy(&out.stderr);
    // `<stdin>:2:1: error: unrecognized instruction mnemonic`
    if let Some((n, msg)) = err.lines().find_map(|l| {
        let rest = l.strip_prefix("<stdin>:")?;
        let (n, rest) = rest.split_once(':')?;
        let msg = rest.split_once(": error: ")?.1;
        Some((n.parse::<usize>().ok()?, msg))
    }) {
        let at = given
            .get(n.wrapping_sub(head + 1))
            .map_or("", String::as_str);
        return Err(Error::Usage(if msg.starts_with("ambiguous operand size") {
            format!("patch asm: `{at}`: how wide is the memory? `dword ptr` before it says 4 bytes")
        } else {
            format!("patch asm: `{at}`: {msg} (llvm-mc, {of})")
        }));
    }
    // laying the code out: `<unknown>:0: error: value of 3505859255 is too large for field of 4 bytes`
    if let Some(msg) = err
        .lines()
        .find_map(|l| l.strip_prefix("<unknown>:0: error: "))
    {
        return Err(Error::Usage(format!(
            "patch asm: a target is too far away: {msg} (llvm-mc, {of})"
        )));
    }
    if !out.status.success() {
        return Err(Error::Other(format!("{prog} failed: {}", err.trim())));
    }
    for l in err.lines() {
        if let Some((_, msg)) = l.split_once(": warning: ") {
            crate::session::note(app.cli.quiet, &format!("llvm-mc: {msg}"));
        }
    }
    if x86 {
        let code = elf_code(&out.stdout)
            .ok_or_else(|| Error::Other(format!("{prog} wrote no object file rda can read")))?;
        return match code {
            Ok(code) => Ok(code.iter().map(|b| format!("{b:02x}")).collect()),
            Err(name) => Err(Error::Usage(format!(
                "patch asm: `{name}` is no register, name or address"
            ))),
        };
    }
    let mut hex = String::new();
    let mut n = 0;
    for l in String::from_utf8_lossy(&out.stdout).lines() {
        let Some(enc) = l
            .split_once("encoding: [")
            .and_then(|(_, r)| r.split_once(']'))
        else {
            continue;
        };
        n += 1;
        let bytes: Vec<Option<u8>> = enc
            .0
            .split(',')
            .map(|b| u8::from_str_radix(b.trim().strip_prefix("0x")?, 16).ok())
            .collect();
        if bytes.len() != 4 || bytes.iter().any(Option::is_none) {
            return Err(Error::Usage(format!(
                "patch asm: `{}`: not one instruction llvm-mc encodes whole ({})",
                given.get(n - 1).map_or("", String::as_str),
                enc.0
            )));
        }
        for b in bytes.into_iter().flatten() {
            hex.push_str(&format!("{b:02x}"));
        }
    }
    if n != lines.len() {
        return Err(Error::Other(format!(
            "llvm-mc encoded {n} of the {} instructions",
            lines.len()
        )));
    }
    Ok(hex)
}

/// The code in an object file of llvm-mc's (ELF, 64-bit, little-endian), or
/// a symbol it leaves for a linker to find.
fn elf_code(obj: &[u8]) -> Option<std::result::Result<Vec<u8>, String>> {
    let num = |at: usize, n: usize| -> Option<usize> {
        let b = obj.get(at..at.checked_add(n)?)?;
        Some(b.iter().rev().fold(0, |v, b| v << 8 | usize::from(*b)))
    };
    if !obj.starts_with(b"\x7fELF\x02\x01") {
        return None;
    }
    let (table, count) = (num(0x28, 8)?, num(0x3c, 2)?);
    // type, flags, offset, size, link
    let section = |i: usize| -> Option<[usize; 5]> {
        let at = table.checked_add(i * 64)?;
        Some([
            num(at + 4, 4)?,
            num(at + 8, 8)?,
            num(at + 24, 8)?,
            num(at + 32, 8)?,
            num(at + 40, 4)?,
        ])
    };
    let all = (0..count).map(section).collect::<Option<Vec<_>>>()?;
    let (progbits, symtab, rela, exec) = (1, 2, 4, 4);
    if all.iter().any(|s| s[0] == rela) {
        let syms = all.iter().find(|s| s[0] == symtab)?;
        let names = all.get(syms[4])?[2];
        // an undefined symbol: its section is 0
        let name = (1..syms[3] / 24).find_map(|i| {
            let at = syms[2] + i * 24;
            (num(at + 6, 2)? == 0).then_some(())?;
            let name = obj.get(names + num(at, 4)?..)?;
            let name = name.split(|b| *b == 0).next()?;
            Some(String::from_utf8_lossy(name).into_owned())
        });
        return Some(Err(name.unwrap_or_default()));
    }
    let code = all
        .iter()
        .find(|s| s[0] == progbits && s[1] & exec != 0)
        .and_then(|s| obj.get(s[2]..s[2].checked_add(s[3])?))?;
    Some(Ok(code.to_vec()))
}

/// `rda export`: the commands that make what was learned, to stdout or a
/// file (a note says how many of each). Over a file holding settings the
/// database lacks (a database built again, not replayed), another
/// binary's export or no export at all, only with `force`. `--for OTHER`:
/// the commands for another build's database, each address moved through
/// the functions matched.
pub fn export(
    app: &App,
    sessions: &mut super::Sessions,
    out: Option<&std::path::Path>,
    fresh: bool,
    force: bool,
    other: Option<&str>,
) -> Result<String> {
    let here = app.db()?;
    let mut args = json!({});
    if let Some(other) = other {
        let there = app.resolve(other)?;
        if there.idb == here.idb {
            return Err(Error::Usage(format!(
                "export --for {other}: OTHER is this database"
            )));
        }
        let p = super::matches::pair(app, sessions, &here, &there, &[])?;
        let (sure, weak): (Vec<_>, Vec<_>) = p.matches.iter().partition(|m| !m.weak());
        // where each instruction went, of a function whose code is the same
        let runs = |m: &super::matches::Match| (!m.changed).then(|| json!(m.runs));
        args["map"] = sure.iter().map(|m| json!([m.a, m.b, runs(m)])).collect();
        args["weak"] = json!(weak.len());
        // a function there with a symbol of its own needs no name
        args["named"] = (p.there.functions.iter())
            .filter_map(|f| Some(json!([f.at, f.symbols.first()?])))
            .collect();
        args["by_slot"] = json!(
            sure.iter()
                .filter(|m| super::matches::how(m) == "slot")
                .count()
        );
        let info = sessions
            .get_db(app, &there)?
            .call("info", json!({}), None)?;
        let input = info.value["data"]["input"].as_str().unwrap_or_default();
        args["for"] = json!({
            "name": input.rsplit('/').next().unwrap_or(input),
            "sha256": info.value["data"]["sha256"],
            "db": other,
        });
    }
    let s = sessions.get_db(app, &here)?;
    let scratch = fresh.then(|| fresh_baseline(app, s)).transpose()?;
    if let Some(dir) = &scratch {
        args["baseline_file"] = json!(dir.join("baseline.json").display().to_string());
    }
    if other.is_none() {
        args["images"] = super::images::of(app, s)?.unwrap_or(Json::Null);
    }
    let r = s.call("export", args, Some(s.opts.open_timeout));
    if let Some(dir) = scratch {
        let _ = std::fs::remove_dir_all(dir);
    }
    let r = r?;
    let text = r.value["text"].as_str().unwrap_or_default().to_string();
    let Some(path) = out else {
        return Ok(text);
    };
    if !force {
        kept(s, path, &text)?;
    }
    crate::config::write_whole(path, &text)
        .map_err(|e| Error::Other(format!("{}: {e}", path.display())))?;
    if other.is_none()
        && let Ok(abs) = std::fs::canonicalize(path)
    {
        crate::store::remember_export(&s.db.idb, &abs);
    }
    let data = &r.value["data"];
    let counts = exported::counted(&data["counts"])
        .unwrap_or_else(|| "nothing differs from the baseline".into());
    let left = exported::counted(&data["left"]).map_or_default(|l| {
        format!("; left out: {l} (not in a function matched, or in one whose code changed)")
    });
    Ok(super::message(
        app,
        &format!("wrote {}: {counts}{left}", path.display()),
    ))
}

/// Refuses to write `text` over `path` when that would lose what `path`
/// holds: settings the database lacks, another binary's export, a file
/// that is no export.
fn kept(s: &Session, path: &std::path::Path, text: &str) -> Result<()> {
    let Ok(bytes) = std::fs::read(path) else {
        return Ok(());
    };
    let shown = path.display();
    let Ok(old) = String::from_utf8(bytes) else {
        return Err(Error::Usage(format!(
            "{shown} is not an export (not text): --force writes over it"
        )));
    };
    if let (Some((name, sha)), Some((_, now))) = (exported::of(&old), exported::of(text))
        && sha != now
    {
        return Err(Error::Usage(format!(
            "{shown} is the export of {name} (sha256 {}…), another binary: --force writes this one's over it",
            sha.get(..12).unwrap_or(&sha)
        )));
    }
    let (by, lines) = exported::lost(&old, text);
    let Some(first) = lines.first() else {
        return Ok(());
    };
    let n = lines.len();
    let what: Vec<String> = by.iter().map(|(k, v)| format!("{v} {k}")).collect();
    let mut first = (*first).to_string();
    if first.chars().count() > 80 {
        first = first.chars().take(79).collect::<String>() + "…";
    }
    Err(Error::Usage(format!(
        "{shown} holds {n} setting{} this database lacks ({}; {}`{first}`): {} puts {} back, then export; --force writes the export without {}",
        if n == 1 { "" } else { "s" },
        what.join(", "),
        if n == 1 { "" } else { "the first: " },
        crate::session::batch_command(&s.db, &s.opts, path),
        if n == 1 { "it" } else { "them" },
        if n == 1 { "it" } else { "them" },
    )))
}

/// A fresh analysis of `db`'s input, as `rda open` makes one, in a scratch
/// directory: its baseline written to `<dir>/baseline.json`. A
/// cache's images start from its base database, as always.
fn fresh_baseline(app: &App, of: &Session) -> Result<std::path::PathBuf> {
    let db = &of.db;
    let info = of.call("info", json!({"kernel": true}), None)?;
    let info = &info.value["data"];
    let btf = info["btf"].as_str().map(|path| super::open::Kernel {
        path: path.into(),
        crc: info["btf_crc"].as_u64(),
    });
    if db.source == db.idb {
        return Err(Error::Usage(format!(
            "{} is an .i64 opened where it is: there is no input to analyse afresh",
            db.idb.display()
        )));
    }
    let dir = crate::pkg::cache_dir().join("fresh").join(format!(
        "{}-{}",
        std::process::id(),
        crate::pkg::nanos()
    ));
    std::fs::create_dir_all(&dir).map_err(|e| Error::Other(format!("{}: {e}", dir.display())))?;
    let name = db
        .idb
        .file_name()
        .map_or_default(|n| n.to_string_lossy().into_owned());
    session::note(
        app.cli.quiet,
        &format!(
            "analysing {} afresh in {} (as long as an open)",
            db.input.display(),
            dir.display()
        ),
    );
    let built = (|| {
        let s = if db.has_images() {
            let scratch = crate::store::Db {
                idb: dir.join(&name),
                ..db.clone()
            };
            super::open::build_images(app, &scratch, false, false)?
        } else {
            let bin = dir.join(name.trim_end_matches(".i64"));
            std::fs::copy(&db.source, &bin)
                .map_err(|e| Error::Other(format!("copy {}: {e}", db.source.display())))?;
            let scratch = crate::store::Db {
                input: bin.clone(),
                idb: dir.join(&name),
                source: bin,
                sha256: db.sha256.clone(),
                cache: db.cache.clone(),
                slice: None, // the slice itself, copied
            };
            let s = Session::connect(&scratch, app.opts()?)?;
            if let Err(e) = super::open::finish(app, &s, false, false, btf.as_ref()) {
                drop(s.shutdown(false));
                return Err(match (e, &btf) {
                    (Error::Remote(r), Some(kernel)) if r.code == "bad_args" => {
                        Error::Usage(format!(
                            "the kernel whose types {} was read with isn't in {} any more ({}): name that build's, `rda open {} --btf VMLINUX`",
                            db.input.display(),
                            kernel.path.display(),
                            r.msg,
                            session::shell_word(&db.input.display().to_string())
                        ))
                    }
                    (e, _) => e,
                });
            }
            s
        };
        let path = dir.join("baseline.json");
        let r = s.call(
            "baseline_dump",
            json!({"path": path.display().to_string()}),
            None,
        );
        drop(s.shutdown(false));
        r.map(|_| ())
    })();
    match built {
        Ok(()) => Ok(dir),
        Err(e) => {
            let _ = std::fs::remove_dir_all(&dir);
            Err(e)
        }
    }
}

pub fn undo(app: &App, s: &Session, list_: bool, redo: bool, n: u32) -> Result<String> {
    if list_ {
        let q = crate::cli::QueryOpts::default();
        return list(
            app,
            s,
            "undo",
            args([("list", json!(true))]),
            &q,
            None,
            None,
            false,
            None,
        );
    }
    let r = s.call("undo", json!({"redo": redo, "n": n}), None)?;
    reply(app, &r.value)
}
