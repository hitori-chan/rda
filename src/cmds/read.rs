//! Reading commands: code, functions, references, memory, symbols, strings.

use serde_json::{Value as Json, json};

use super::{Sessions, args, list, object, object_fields, usage};
use crate::app::App;
use crate::cli::{
    CgCmd, ClassCmd, DecArgs, DisArgs, FindCmd, FnCmd, FnMemArgs, MemCmd, QueryOpts, StrCmd,
    SymCmd, XrefCmd,
};
use crate::error::{Error, Result};
use crate::render::{self, Format};
use crate::say;
use crate::session::Session;

pub fn dis(app: &App, s: &Session, a: &DisArgs) -> Result<String> {
    // `A..B`; no name starts with a digit, but a Rust symbol has `..` in it.
    // Six hex digits are an address, as rda prints it (`fffffe00…`)
    let address = |s: &str| {
        s.starts_with(|c: char| c.is_ascii_digit())
            || s.len() >= 6 && s.bytes().all(|c| c.is_ascii_hexdigit())
    };
    let (from, to) = match a.target.split_once("..") {
        Some((from, to)) if address(from) && !to.is_empty() => {
            if a.end.is_some() || a.num.is_some() || a.context.is_some() {
                return Err(usage(format!(
                    "{} says where it ends: no --end, -n or -C with it",
                    a.target
                )));
            }
            (from, Some(to))
        }
        _ => (a.target.as_str(), a.end.as_deref()),
    };
    let m = args([
        ("target", json!(from)),
        ("n", json!(a.num)),
        ("few", json!(few(&a.q))),
        ("end", json!(to)),
        ("context", json!(a.context)),
    ]);
    list(app, s, "dis", m, &a.q, None, None, false, Some(Format::Asm))
}

/// `--limit N`, for what `-n N` says how much to read of (`dis` at an
/// address, `mem read --as`): with nothing else that says it, this does,
/// whatever a filter then keeps.
fn few(q: &QueryOpts) -> Option<usize> {
    q.limit.filter(|&n| n > 0)
}

/// `fn mem`: a row per load and store of each function's C.
fn fn_mem(app: &App, s: &Session, a: &FnMemArgs) -> Result<String> {
    let targets = stdin_targets(&a.targets, "fn mem", "functions")?;
    let m = args([
        ("targets", json!(targets)),
        ("depth", json!(a.depth)),
        ("via", json!(a.via)),
        ("mba", json!(a.mba)),
    ]);
    let mut rows = Vec::new();
    let mut got = |v: &mut Json| {
        if let Some(a) = v.get_mut("rows").and_then(Json::as_array_mut) {
            rows.append(a);
        }
        Ok(())
    };
    if a.depth.is_some() || !a.via.is_empty() {
        got(&mut s.call("fn_mem", Json::Object(m), None)?.value)?; // one walk from them all
    } else {
        each_function(s, "fn_mem", m, &targets, got)?;
    }
    let (failed, rows): (Vec<Json>, Vec<Json>) =
        rows.into_iter().partition(|r| r.get("error").is_some());
    // what a filter or `--fields` would hide: a function that gave no rows
    if !failed.is_empty() {
        let why = reasons(&failed);
        if failed.len() >= targets.len() {
            return Err(Error::Other(why));
        }
        for line in why.lines() {
            say::note(false, line);
        }
    }
    super::list_local(app, rows, &a.q, false)
}

/// `cmd` (`dec`, `fn_mem`) on `targets`, some functions a call: each has the
/// command's time (one function's C may take seconds, and a list from a pipe
/// may have thousands). `got` takes each reply as it comes.
pub(super) fn each_function(
    s: &Session,
    cmd: &str,
    mut m: serde_json::Map<String, Json>,
    targets: &[String],
    mut got: impl FnMut(&mut Json) -> Result<()>,
) -> Result<()> {
    let (mut done, total) = (0, targets.len());
    let name = cmd.replace('_', " ");
    let mut said = std::time::Instant::now();
    while done < total {
        let chunk = &targets[done..total.min(done + 16)];
        m.insert("targets".into(), json!(chunk));
        m.insert("nth".into(), json!([done + 1, total]));
        let mut r = s
            .call(cmd, Json::Object(m.clone()), None)
            .inspect_err(|_| {
                if done > 0 {
                    say::note(
                        false,
                        &format!("{name}: stopped after {done} of {total} functions"),
                    );
                }
            })?;
        let rest = r.value["rest"].as_u64().unwrap_or(0) as usize;
        done += chunk.len() - rest.min(chunk.len() - 1);
        got(&mut r.value)?;
        if done < total && said.elapsed().as_secs() >= 30 {
            said = std::time::Instant::now();
            say::note(
                s.opts.quiet,
                &format!("{name}: {done} of {total} functions"),
            );
        }
    }
    Ok(())
}

/// Why each of the functions `rows` failed, a line each.
fn reasons(rows: &[Json]) -> String {
    let line = |r: &Json| {
        format!(
            "{}: {}",
            r["name"].as_str().unwrap_or("?"),
            r["error"].as_str().unwrap_or("")
        )
    };
    rows.iter().map(line).collect::<Vec<_>>().join("\n")
}

/// A target `-`: the targets on stdin, the first column of each line (what
/// a list prints first, two spaces or a tab after it; names have single
/// spaces, `-[Catacomb save:]`: `rda fn ls … | rda dec - --out dir/`). `cmd` and
/// `what` (`functions`) for the messages.
pub(super) fn stdin_targets(given: &[String], cmd: &str, what: &str) -> Result<Vec<String>> {
    if !given.iter().any(|t| t == "-") {
        return Ok(given.to_vec());
    }
    let text = super::input_text(
        Some("-"),
        None,
        &format!("{cmd} - reads the {what} from stdin"),
    )?;
    let mut out = Vec::new();
    for t in given {
        if t == "-" {
            out.extend(
                text.lines()
                    .filter_map(|l| l.trim().split('\t').next())
                    .filter_map(|l| l.split("  ").next())
                    .filter(|w| !w.is_empty() && !w.starts_with("no ") && !w.starts_with('['))
                    .map(str::to_string),
            );
        } else {
            out.push(t.clone());
        }
    }
    if out.is_empty() {
        return Err(Error::Usage(format!("{cmd} -: no {what} on stdin")));
    }
    Ok(out)
}

pub fn dec(app: &App, s: &Session, a: &DecArgs) -> Result<String> {
    let fmt = app.format(Some(Format::C))?;
    let targets = match (&a.at, a.targets.is_empty()) {
        (Some(at), true) => vec![at.clone()], // the function holding it
        _ => stdin_targets(&a.targets, "dec", "functions")?,
    };
    // Line numbers are for moving a window of the C (--lines, --grep,
    // --at, --case), in text: the whole C is plain, as grep and diff want it.
    let window = a.lines.is_some() || a.grep.is_some() || a.at.is_some() || a.case.is_some();
    // The workspace's fold rules, unless --raw asks for every line.
    let folds: Vec<Json> = if a.raw {
        Vec::new()
    } else {
        app.config
            .folds(s.opts.alias.as_deref())?
            .into_iter()
            .map(|f| json!({"name": f.name, "match": f.pattern, "replace": f.replace}))
            .collect()
    };
    let m = args([
        ("targets", json!(targets)),
        ("lines", json!(a.lines)),
        ("grep", json!(a.grep)),
        ("at", json!(a.at)),
        ("case", json!(a.case)),
        ("context", json!(a.context)),
        ("addr", json!(a.addr)),
        ("no_locals", json!(a.no_locals)),
        ("raw", json!(a.raw)),
        ("mba", json!(a.mba)),
        (
            "fold",
            if folds.is_empty() {
                Json::Null
            } else {
                json!(folds)
            },
        ),
        (
            "plain",
            json!(!window || a.out.is_some() || fmt != Format::C),
        ),
    ]);
    let to_dir = a
        .out
        .as_deref()
        .filter(|o| o.is_dir() || o.to_string_lossy().ends_with('/'));
    let mut dir = to_dir.map(Files::new);
    let mut rows = Vec::new(); // a folder's: those that failed
    each_function(s, "dec", m, &targets, |v| {
        let Some(got) = v.get_mut("rows").and_then(Json::as_array_mut) else {
            return Ok(());
        };
        for mut r in got.drain(..) {
            let tip = r["error"]
                .as_str()
                .filter(|e| e.starts_with("no address or name matches"))
                .and_then(|_| app.database_tip(r["name"].as_str()?));
            if let Some(t) = tip {
                r["error"] = json!(format!("no address or name matches it; {t}"));
            }
            match &mut dir {
                Some(d) if r.get("error").is_none() => d.write(&r)?,
                _ => rows.push(r),
            }
        }
        Ok(())
    })?;
    let failed: Vec<Json> = rows
        .iter()
        .filter(|r| r.get("error").is_some())
        .cloned()
        .collect();
    let made = dir
        .as_ref()
        .map_or(rows.len() - failed.len(), |d| d.names.len());
    if made == 0 && !failed.is_empty() {
        return Err(Error::Other(reasons(&failed))); // nothing decompiled: --out's file stays as it was
    }
    let Some(out) = &a.out else {
        return render::render(&rows, fmt);
    };
    let lines = if let Some(d) = &dir {
        d.lines
    } else {
        let text = render::render(&rows, Format::C)?; // a failed one's reason too, a comment
        std::fs::write(out, &text).map_err(|e| Error::Other(format!("{}: {e}", out.display())))?;
        text.lines().count()
    };
    let mut msg = format!("wrote {} ({made} functions, {lines} lines)", out.display());
    if !failed.is_empty() {
        const SAID: usize = 10;
        msg += &format!("; {} failed", failed.len());
        for line in reasons(&failed[..failed.len().min(SAID)]).lines() {
            say::note(false, line);
        }
        if failed.len() > SAID {
            say::note(false, &format!("… and {} more", failed.len() - SAID));
        }
    }
    Ok(super::message(app, &msg))
}

/// `dec --out DIR/`: a file per function, as `dec F` prints it, each written
/// as it is made (what a long list made before it was stopped stays).
struct Files<'a> {
    dir: &'a std::path::Path,
    names: std::collections::HashSet<String>,
    lines: usize,
}

impl<'a> Files<'a> {
    fn new(dir: &'a std::path::Path) -> Files<'a> {
        Files {
            dir,
            names: std::collections::HashSet::new(),
            lines: 0,
        }
    }

    fn write(&mut self, r: &Json) -> Result<()> {
        if self.names.is_empty() {
            std::fs::create_dir_all(self.dir)
                .map_err(|e| Error::Other(format!("{}: {e}", self.dir.display())))?;
        }
        let mut file = file_name(r["name"].as_str().unwrap_or("function"));
        if !self.names.insert(file.clone()) {
            file = format!("{file}@{}", r["address"].as_str().unwrap_or("?"));
            self.names.insert(file.clone());
        }
        let text = render::render(std::slice::from_ref(r), Format::C)?;
        self.lines += text.lines().count();
        let path = self.dir.join(format!("{file}.c"));
        std::fs::write(&path, &text).map_err(|e| Error::Other(format!("{}: {e}", path.display())))
    }
}

/// A function's name as a file name: `/`, spaces and what a shell reads
/// specially become `_`; 200 bytes at most, of the 255 a file system takes.
fn file_name(name: &str) -> String {
    let mut f: String = name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || "_.:~+-".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect();
    f.truncate(f.floor_char_boundary(200));
    if f.starts_with('.') || f.starts_with('-') {
        format!("_{f}")
    } else {
        f
    }
}

pub fn func(app: &App, s: &Session, c: &FnCmd) -> Result<String> {
    match c {
        FnCmd::Ls {
            pattern,
            start,
            end,
            q,
        } => {
            let m = args([("start", json!(start)), ("end", json!(end))]);
            // the prototype and mangled name are `fn get`'s: a listing shows
            // them when --fields names them (filters and sorts see them)
            let mut q = q.clone();
            q.fields.get_or_insert_with(|| "-signature,mangled".into());
            list(
                app,
                s,
                "fn_ls",
                m,
                &q,
                pattern.as_deref(),
                Some("name"),
                true,
                None,
            )
        }
        FnCmd::Gaps { q } => list(
            app,
            s,
            "fn_gaps",
            args([]),
            q,
            None,
            Some("loc"),
            true,
            None,
        ),
        FnCmd::Get { target, fields } => {
            let r = s.call("fn_get", json!({"target": target}), None)?;
            object_fields(app, &r.value["data"], fields.as_deref())
        }
        FnCmd::Mem(a) => fn_mem(app, s, a),
        _ => unreachable!("writes are cmds::write's"),
    }
}

pub fn xref(app: &App, sessions: &mut Sessions, c: &XrefCmd) -> Result<String> {
    let (cmd, target, all, q) = match c {
        XrefCmd::To {
            target,
            r#in: Some(other),
            q,
            ..
        } => return xref_in(app, sessions, target, other, q),
        XrefCmd::To { target, all, q, .. } => ("xref_to", target, *all, q),
        XrefCmd::From { target, q } => ("xref_from", target, false, q),
    };
    list(
        app,
        sessions.get(app)?,
        cmd,
        args([("target", json!(target)), ("all", json!(all))]),
        &no_function(q),
        None,
        Some("loc"),
        true,
        None,
    )
}

/// `xref to TARGET --in OTHER`: what to look for, from the target's
/// database; the references, from OTHER's.
fn xref_in(
    app: &App,
    sessions: &mut Sessions,
    target: &str,
    other: &str,
    q: &QueryOpts,
) -> Result<String> {
    let here = app.db()?;
    let there = app.resolve(other)?;
    if there.idb == here.idb {
        return Err(usage(format!(
            "--in {other}: OTHER is this database (`rda xref to {}` looks here)",
            say::shell_word(target)
        )));
    }
    let keys = sessions
        .get_db(app, &here)?
        .call("xref_keys", json!({"target": target}), None)?
        .value["data"]
        .take();
    list(
        app,
        sessions.get_db(app, &there)?,
        "xref_in",
        args([("keys", keys), ("db", json!(other))]),
        &no_function(q),
        None,
        Some("loc"),
        true,
        None,
    )
}

pub fn cg(app: &App, s: &Session, c: &CgCmd) -> Result<String> {
    let (cmd, target, depth, q) = match c {
        CgCmd::Callers { target, depth, q } => ("cg_callers", target, depth, q),
        CgCmd::Callees { target, depth, q } => ("cg_callees", target, depth, q),
    };
    let m = args([("target", json!(target)), ("depth", json!(depth))]);
    list(app, s, cmd, m, q, None, Some("name"), true, None)
}

pub fn addr(app: &App, s: &Session, targets: &[String], q: &QueryOpts) -> Result<String> {
    let r = s.call("addr", json!({"targets": targets}), None)?;
    let rows = r
        .value
        .get("rows")
        .and_then(Json::as_array)
        .cloned()
        .unwrap_or_default();
    // A bad address is an error row among good ones; alone, the command's
    // error (one address: the package's own, so another database that
    // maps it is named).
    if !rows.is_empty() && rows.iter().all(|r| r.get("error").is_some()) {
        let s = |r: &Json, k: &str| r.get(k).and_then(Json::as_str).map(str::to_string);
        if let [r] = rows.as_slice() {
            return Err(Error::Remote(crate::error::Remote {
                code: s(r, "code").unwrap_or_else(|| "not_found".into()),
                msg: s(r, "error").unwrap_or_default(),
                hint: s(r, "hint"),
                address: s(r, "address"),
            }));
        }
        let why: Vec<String> = rows
            .iter()
            .map(|r| {
                let hint = s(r, "hint").map_or_else(String::new, |h| format!(" ({h})"));
                format!("{}{hint}", s(r, "error").unwrap_or_default())
            })
            .collect();
        return Err(Error::Other(why.join("; ")));
    }
    let human =
        app.format(None)? == Format::Table && q.fields.is_none() && q.filter.is_empty() && !q.count;
    if human {
        return Ok(render::render_addr(&rows));
    }
    super::list_local(app, rows, q, false)
}

pub fn mem(app: &App, s: &Session, c: &MemCmd) -> Result<String> {
    match c {
        MemCmd::Map { q } => list(
            app,
            s,
            "mem_map",
            args([]),
            q,
            None,
            Some("name"),
            false,
            None,
        ),
        MemCmd::Read {
            target,
            size,
            as_type,
            num,
            file_offset,
            file_bytes,
            q,
        } => {
            let m = args([
                ("target", json!(target)),
                ("size", json!(size)),
                ("as", json!(as_type)),
                ("n", json!(num)),
                ("few", json!(few(q))),
                ("file_offset", json!(file_offset)),
                ("file_bytes", json!(file_bytes)),
            ]);
            if as_type.is_some() {
                return list(app, s, "mem_read", m, q, None, None, false, None);
            }
            let r = s.call("mem_read", Json::Object(m), None)?;
            let d = &r.value["data"];
            let fmt = app.format(None)?;
            Ok(if fmt == Format::Table {
                render::render_hexdump(d)
            } else {
                object(app, d)?
            })
        }
    }
}

pub fn sym(app: &App, s: &Session, c: &SymCmd) -> Result<String> {
    match c {
        SymCmd::Ls { pattern, all, q } => list(
            app,
            s,
            "sym_ls",
            args([("all", json!(all))]),
            q,
            pattern.as_deref(),
            Some("name"),
            true,
            None,
        ),
        _ => unreachable!("writes are cmds::write's"),
    }
}

pub fn strings(app: &App, s: &Session, c: &StrCmd) -> Result<String> {
    match c {
        StrCmd::Ls { pattern, refs, q } => list(
            app,
            s,
            "str_ls",
            args([("refs", json!(refs))]),
            q,
            pattern.as_deref(),
            Some("value"),
            true,
            None,
        ),
    }
}

pub fn find(app: &App, s: &Session, c: &FindCmd) -> Result<String> {
    let (cmd, m, q) = match c {
        FindCmd::Str { text, refs, q } => (
            "find_str",
            args([("text", json!(text)), ("refs", json!(refs))]),
            q,
        ),
        FindCmd::Bytes { hex, q } => ("find_bytes", args([("hex", json!(hex))]), q),
        FindCmd::Const {
            value,
            size,
            halves,
            q,
        } => (
            "find_const",
            args([
                ("value", json!(value)),
                ("size", json!(size)),
                ("halves", json!(halves)),
            ]),
            q,
        ),
        FindCmd::Insn {
            pattern,
            regex,
            start,
            end,
            q,
        } => (
            "find_insn",
            args([
                ("pattern", json!(pattern)),
                ("regex", json!(regex)),
                ("start", json!(start)),
                ("end", json!(end)),
            ]),
            q,
        ),
        FindCmd::Sysreg {
            reg,
            read,
            write,
            q,
        } => {
            let access = match (read, write) {
                (true, _) => json!("read"),
                (_, true) => json!("write"),
                _ => Json::Null,
            };
            (
                "find_sysreg",
                args([("reg", json!(reg)), ("access", access)]),
                q,
            )
        }
        FindCmd::Crypto { q } => ("find_crypto", args([]), q),
        FindCmd::C { pattern, regex, q } => {
            let images = crate::store::opened_images(&s.db);
            let opened = opened_images(&images, q.filter().as_deref());
            (
                "find_c",
                args([
                    ("pattern", json!(pattern)),
                    ("regex", json!(regex)),
                    ("opened", json!(opened)),
                ]),
                q,
            )
        }
        FindCmd::Calls {
            target,
            args: with_args,
            q,
        } => {
            let m = args([("target", json!(target)), ("args", json!(with_args))]);
            let q = &no_function(q);
            return list(app, s, "find_calls", m, q, None, Some("loc"), true, None);
        }
    };
    let q = &if matches!(
        c,
        FindCmd::Bytes { .. }
            | FindCmd::Const { .. }
            | FindCmd::Insn { .. }
            | FindCmd::Sysreg { .. }
            | FindCmd::Crypto { .. }
    ) {
        no_function(q)
    } else {
        q.clone()
    };
    list(app, s, cmd, m, q, None, None, true, None)
}

/// What `find c` searches in a cache's database unless `-f` names an
/// image: the images it was opened for, as its segments name them (a
/// kext's bundle id, a dyld cache image's last part). An image's database
/// holds others too (libobjc, stubs; a kext's, the kernel): decompiling
/// them too takes a search three times as long.
fn opened_images(images: &[String], filter: Option<&str>) -> Vec<String> {
    let names_image = filter
        .and_then(|f| rda_common::filter::Filter::parse(f).ok())
        .is_some_and(|f| f.fields().contains(&"image"));
    if names_image {
        return Vec::new();
    }
    images
        .iter()
        .map(|i| crate::dsc::short(i).to_string())
        .collect()
}

/// A row's `loc` (`AGFA_PowerUp+0x91c`) names its function: `function`
/// shows when --fields names it (filters and sorts see it).
fn no_function(q: &QueryOpts) -> QueryOpts {
    let mut q = q.clone();
    q.fields.get_or_insert_with(|| "-function".into());
    q
}

pub fn class(app: &App, s: &Session, c: &ClassCmd) -> Result<String> {
    match c {
        ClassCmd::Ls { pattern, q } => list(
            app,
            s,
            "class_ls",
            args([]),
            q,
            pattern.as_deref(),
            Some("class"),
            true,
            None,
        ),
        ClassCmd::Get { target, fields } => {
            let r = s.call("class_get", json!({"target": target}), None)?;
            object_fields(app, &r.value["data"], fields.as_deref())
        }
        ClassCmd::Slots { target, q } => list(
            app,
            s,
            "class_slots",
            args([("target", json!(target))]),
            q,
            None,
            Some("target"),
            false,
            None,
        ),
        ClassCmd::Fields { target, q } => list(
            app,
            s,
            "class_fields",
            args([("target", json!(target))]),
            q,
            None,
            Some("member"),
            false,
            None,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::{file_name, opened_images};

    #[test]
    fn a_long_name_is_a_file_name() {
        assert_eq!(file_name("-[A b:]"), "_-_A_b:_");
        assert_eq!(file_name(&"\u{5b89}".repeat(100)), "\u{5b89}".repeat(66));
        assert_eq!(file_name(&"a".repeat(300)), "a".repeat(200));
    }

    #[test]
    fn find_c_searches_the_images_opened() {
        let dsc = ["/System/Library/MediaCapture/H13ISP.mediacapture/H13ISP".to_string()];
        let kc = ["com.apple.AGXG15C".to_string()];
        assert_eq!(opened_images(&dsc, None), ["H13ISP"]);
        assert_eq!(
            opened_images(&kc, Some("function ~ Power")),
            ["com.apple.AGXG15C"]
        );
        // -f naming an image says which: every image's, with `image ~ ''`
        assert!(opened_images(&kc, Some("image ~ ''")).is_empty());
        assert!(opened_images(&kc, Some("(size > 9) AND (NOT image = x)")).is_empty());
        // a database of no cache's images: none
        assert!(opened_images(&[], None).is_empty());
    }
}
