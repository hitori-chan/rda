//! Comparisons: `diff fn` (decompiled C, unified), `diff data` (bytes),
//! `diff prog` (every function, by BinDiff). OTHER is another database:
//! an alias or a path, as `-d` takes.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value as Json, json};

use super::matches::{self, Items};
use super::{Sessions, list_local, usage};
use crate::app::App;
use crate::cli::{DiffCmd, QueryOpts};
use crate::error::{Error, Result};
use crate::hex;
use crate::kcdiff::{self, Cache, Change, Compared, Function};
use crate::session::{self, Session};
use crate::store::{self, Db};
use crate::textdiff;

pub fn run(app: &App, sessions: &mut Sessions, c: &DiffCmd) -> Result<String> {
    match c {
        DiffCmd::Fn {
            target,
            other_fn,
            vs,
            depth: Some(depth),
            ..
        } => diff_tree(
            app,
            sessions,
            target,
            other_fn.as_deref(),
            vs.as_deref(),
            *depth,
        ),
        DiffCmd::Fn {
            target,
            other_fn,
            vs,
            unified,
            normalize,
            stat,
            ..
        } => diff_fn(
            app,
            sessions,
            target,
            other_fn.as_deref(),
            vs.as_deref(),
            *unified,
            *normalize,
            *stat,
        ),
        DiffCmd::Data {
            target,
            len,
            vs,
            vs_addr,
            as_type,
            q,
        } if as_type.is_some() => diff_ptrs(
            app,
            sessions,
            target,
            *len,
            vs.as_deref(),
            vs_addr.as_deref(),
            q,
        ),
        DiffCmd::Data {
            target,
            len,
            vs,
            vs_addr,
            q,
            ..
        } => diff_data(
            app,
            sessions,
            target,
            *len,
            vs.as_deref(),
            vs_addr.as_deref(),
            q,
        ),
        DiffCmd::Addr { targets, vs, q } => diff_addr(app, sessions, targets, vs, q),
        DiffCmd::Prog { vs, q } => diff_prog(app, sessions, vs, q),
        DiffCmd::Images { image, vs, q } => diff_images(app, vs, image.as_deref(), q),
    }
}

/// The C of `func` in session `s`, and its printed name.
fn c_of(s: &Session, func: &str) -> Result<(String, String)> {
    let r = s.call(
        "dec",
        json!({"targets": [func], "raw": true, "plain": true}),
        None,
    )?;
    let row = r.value["rows"]
        .get(0)
        .cloned()
        .ok_or_else(|| Error::Other(format!("no C for {func}")))?;
    if let Some(e) = row.get("error").and_then(Json::as_str) {
        return Err(Error::Other(format!("{func}: {e}")));
    }
    Ok((
        row["code"].as_str().unwrap_or_default().to_string(),
        row["name"].as_str().unwrap_or(func).to_string(),
    ))
}

/// The two databases of `diff fn`: this one, and OTHER's or this again.
fn sides(app: &App, other_fn: Option<&str>, vs: Option<&str>) -> Result<(Db, Db)> {
    if other_fn.is_none() && vs.is_none() {
        return Err(usage(
            "diff fn F needs another function (F_B) or another database (--vs OTHER)",
        ));
    }
    let here = app.db()?;
    let there = vs.map_or_else(|| Ok(here.clone()), |v| app.resolve(v))?;
    Ok((here, there))
}

/// How alike two functions' C is: the share of their lines both have, and
/// the lines only one has.
struct Alike {
    similarity: Json,
    added: usize,
    removed: usize,
}

fn alike(a: &str, b: &str) -> Alike {
    let (a, b): (Vec<&str>, Vec<&str>) = (a.lines().collect(), b.lines().collect());
    let ops = textdiff::diff(&a, &b);
    let count = |f: fn(&textdiff::Op) -> bool| ops.iter().filter(|o| f(o)).count();
    let same = count(|o| matches!(o, textdiff::Op::Same(..)));
    let total = a.len() + b.len();
    Alike {
        similarity: round(if total == 0 {
            1.0
        } else {
            2.0 * same as f64 / total as f64
        }),
        added: count(|o| matches!(o, textdiff::Op::Add(_))),
        removed: count(|o| matches!(o, textdiff::Op::Del(_))),
    }
}

#[allow(clippy::too_many_arguments)]
fn diff_fn(
    app: &App,
    sessions: &mut Sessions,
    target: &str,
    other_fn: Option<&str>,
    vs: Option<&str>,
    context: usize,
    normalize: bool,
    stat: bool,
) -> Result<String> {
    let (here, there) = sides(app, other_fn, vs)?;
    let (a, name_a) = c_of(sessions.get_db(app, &here)?, target)?;
    let fb = other_fn.unwrap_or(target);
    let (b, name_b) = c_of(sessions.get_db(app, &there)?, fb).map_err(|e| match vs {
        Some(v) if other_fn.is_none() => {
            let (f, vs) = (session::shell_word(target), session::shell_word(v));
            Error::Other(format!(
                "{e}\n(the function may have another name in {v}: `rda diff fn {f} NAME --vs {vs}`, or `rda diff prog --vs {vs}` matches them)"
            ))
        }
        _ => e,
    })?;
    let (a, b) = if normalize {
        (normal_c(&a), normal_c(&b))
    } else {
        (a, b)
    };
    let label = |db: &Db, n: &str| match vs {
        Some(_) => format!("{} ({})", n, db.name()),
        None => n.to_string(),
    };
    if stat {
        let c = alike(&a, &b);
        return super::object(
            app,
            &json!({
                "name": label(&here, &name_a),
                "other": label(&there, &name_b),
                "similarity": c.similarity,
                "added": c.added,
                "removed": c.removed,
            }),
        );
    }
    let out = textdiff::unified(
        &a.lines().collect::<Vec<_>>(),
        &b.lines().collect::<Vec<_>>(),
        &label(&here, &name_a),
        &label(&there, &name_b),
        context,
    );
    if out.is_empty() {
        return Ok("no difference\n".into()); // text, as a diff is
    }
    Ok(session::printable(&out)) // a comment in the C may be the binary's text
}

/// A side of `diff fn --depth`: the function, then those it calls, N deep:
/// (name, depth, address).
fn tree_of(s: &Session, func: &str, depth: u32) -> Result<Vec<(String, u64, String)>> {
    let root = s.call("fn_get", json!({"target": func}), None)?;
    let d = &root.value["data"];
    let mut out = vec![(
        d["name"].as_str().unwrap_or(func).to_string(),
        0,
        d["address"].as_str().unwrap_or(func).to_string(),
    )];
    let r = s.call(
        "cg_callees",
        json!({"target": func, "depth": depth, "limit": 0}),
        None,
    )?;
    for row in r.value["rows"].as_array().into_iter().flatten() {
        if let (Some(n), Some(a)) = (row["name"].as_str(), row["address"].as_str()) {
            out.push((
                n.to_string(),
                row["depth"].as_u64().unwrap_or(1),
                a.to_string(),
            ));
        }
    }
    Ok(out)
}

/// A function's C on a side of `diff fn --depth`, normalized.
enum Side {
    C(String),
    /// Hex-Rays gives none.
    Failed,
    /// It has none: an import.
    Import,
}

/// The C of each function (by address).
fn cs_of(s: &Session, addrs: &[&str]) -> Result<HashMap<String, Side>> {
    let targets: Vec<String> = addrs.iter().map(|a| (*a).to_string()).collect();
    let mut m = serde_json::Map::new();
    m.insert("raw".into(), json!(true));
    m.insert("plain".into(), json!(true));
    let mut cs = Vec::new(); // a row each, in order
    super::read::each_function(s, "dec", m, &targets, |v| {
        let rows = v["rows"].as_array().into_iter().flatten();
        cs.extend(rows.map(|row| {
            if row.get("error").is_none() {
                Side::C(normal_c(row["code"].as_str().unwrap_or_default()))
            } else if row.get("address").is_none() || row.get("import").is_some() {
                Side::Import // or no function is there
            } else {
                Side::Failed
            }
        }));
        Ok(())
    })?;
    Ok(targets.into_iter().zip(cs).collect())
}

/// `diff fn F --depth N`: F's call tree here and F_B's there, functions
/// matched by name (F with F_B), one row per pair whose normalized C
/// differs and per function only one side calls.
fn diff_tree(
    app: &App,
    sessions: &mut Sessions,
    target: &str,
    other_fn: Option<&str>,
    vs: Option<&str>,
    depth: u32,
) -> Result<String> {
    let (here, there) = sides(app, other_fn, vs)?;
    let a = tree_of(sessions.get_db(app, &here)?, target, depth)?;
    let b = tree_of(
        sessions.get_db(app, &there)?,
        other_fn.unwrap_or(target),
        depth,
    )?;
    // the roots pair whatever their names; the rest by name, at the depth
    // each is first reached here (else there)
    let key = |t: &[(String, u64, String)], i: usize| {
        if i == 0 {
            String::new()
        } else {
            t[i].0.clone()
        }
    };
    let mut pairs: Vec<(String, u64, Option<&str>, Option<&str>)> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    for (side, t) in [(0, &a), (1, &b)] {
        for (i, (name, d, addr)) in t.iter().enumerate() {
            let k = key(t, i);
            let j = *at.entry(k).or_insert_with(|| {
                pairs.push((name.clone(), *d, None, None));
                pairs.len() - 1
            });
            let p = &mut pairs[j];
            if side == 0 {
                p.2.get_or_insert(addr);
            } else {
                p.3.get_or_insert(addr);
            }
        }
    }
    let ca = cs_of(
        sessions.get_db(app, &here)?,
        &pairs.iter().filter_map(|p| p.2).collect::<Vec<_>>(),
    )?;
    let cb = cs_of(
        sessions.get_db(app, &there)?,
        &pairs.iter().filter_map(|p| p.3).collect::<Vec<_>>(),
    )?;
    let mut rows = Vec::new();
    let mut same = 0;
    for (name, d, x, y) in &pairs {
        let row = match (x.and_then(|x| ca.get(x)), y.and_then(|y| cb.get(y))) {
            (_, None) => json!({"status": "only here"}),
            (None, _) => json!({"status": "only there"}),
            (Some(Side::C(cx)), Some(Side::C(cy))) => {
                let c = alike(cx, cy);
                if c.added == 0 && c.removed == 0 {
                    same += 1;
                    continue;
                }
                json!({"status": "changed", "similarity": c.similarity, "added": c.added, "removed": c.removed})
            }
            (Some(Side::Import), Some(Side::Import)) => continue,
            (Some(Side::C(_)), _) => json!({"status": "no C there"}),
            (_, Some(Side::C(_))) => json!({"status": "no C here"}),
            _ => json!({"status": "no C"}), // on neither side
        };
        let mut row = row;
        row["name"] = json!(name);
        row["depth"] = json!(d);
        rows.push(row);
    }
    let t = if same == 1 { "function" } else { "functions" };
    session::note(
        app.cli.quiet,
        &format!("{same} {t} of the tree the same (their C normalized, as --normalize does)"),
    );
    let q = QueryOpts {
        fields: Some("name,depth,status,similarity,added,removed".into()),
        ..QueryOpts::default()
    };
    list_local(app, rows, &q, false)
}

/// C with what differs between builds of the same code masked: names made
/// from addresses (`sub_FFFFFE0008EA3980`), address-sized constants, the
/// decompiler's own variables (renumbered by first use) and stack notes.
#[must_use]
pub fn normal_c(code: &str) -> String {
    static RES: std::sync::OnceLock<[regex::Regex; 4]> = std::sync::OnceLock::new();
    let [auto, konst, var, notes] = RES.get_or_init(|| {
        [
            r"\b(sub|loc|locret|off|unk|byte|word|dword|qword|xmmword|stru|asc|nullsub|j|def|jpt|ext|FUN|DAT|PTR|LAB)_[0-9a-fA-F]{6,16}\b",
            r"\b0x[0-9a-fA-F]{8,16}(?:LL|uLL|ull|LLU)?\b",
            r"\bv\d+\b",
            r"\s*// \[[^\]]*\](?: \[[^\]]*\])*",
        ]
        .map(|r| regex::Regex::new(r).expect("static regex"))
    });
    let code = notes.replace_all(code, "");
    let code = auto.replace_all(&code, "${1}_*");
    let code = konst.replace_all(&code, "0x*");
    let mut ids: HashMap<String, usize> = HashMap::new();
    var.replace_all(&code, |c: &regex::Captures| {
        let next = ids.len() + 1;
        format!("v{}", ids.entry(c[0].to_string()).or_insert(next))
    })
    .into_owned()
}

fn diff_data(
    app: &App,
    sessions: &mut Sessions,
    target: &str,
    len: usize,
    vs: Option<&str>,
    vs_addr: Option<&str>,
    q: &QueryOpts,
) -> Result<String> {
    if len == 0 || len > 1 << 20 {
        return Err(usage("LEN: 1 to 1048576 bytes"));
    }
    let read = |s: &Session, t: &str| -> Result<(String, Vec<u8>)> {
        let r = s.call("mem_read", json!({"target": t, "size": len}), None)?;
        let d = &r.value["data"];
        let hex = d["hex"].as_str().unwrap_or_default();
        let bytes = (0..hex.len() / 2)
            .filter_map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok())
            .collect();
        Ok((d["address"].as_str().unwrap_or_default().to_string(), bytes))
    };
    let here = app.db()?;
    let (aa, a) = read(sessions.get_db(app, &here)?, target)?;
    let there = vs.map(|v| app.resolve(v)).transpose()?.unwrap_or(here);
    let (ab, b) = read(sessions.get_db(app, &there)?, vs_addr.unwrap_or(target))?;
    let base_a = u64::from_str_radix(&aa, 16).unwrap_or(0);
    let base_b = u64::from_str_radix(&ab, 16).unwrap_or(0);
    let mut rows = Vec::new();
    let n = a.len().max(b.len());
    let mut i = 0;
    while i < n {
        if a.get(i) == b.get(i) {
            i += 1;
            continue;
        }
        let start = i;
        while i < n && a.get(i) != b.get(i) {
            i += 1;
        }
        let hex = |v: &[u8], r: std::ops::Range<usize>| -> String {
            v.get(r.start.min(v.len())..r.end.min(v.len()))
                .map_or_default(hex::encode)
        };
        rows.push(json!({
            "offset": format!("{start:#x}"),
            "address": format!("{:08x}", base_a + start as u64),
            "other_address": (base_b != base_a).then(|| format!("{:08x}", base_b + start as u64)),
            "size": i - start,
            "bytes": hex(&a, start..i),
            "other_bytes": hex(&b, start..i),
        }));
    }
    if rows.is_empty() {
        return Ok(super::message(app, &format!("the {n} bytes are the same")));
    }
    list_local(app, rows, q, false)
}

/// `diff data --as ptr`: LEN bytes of pointers on each side, slot by slot,
/// compared by what they point to (`name+0xoff`), so a table moved or
/// relinked between builds shows only what changed. Slots that hold
/// another image's address on both sides (nothing names them) are left out.
fn diff_ptrs(
    app: &App,
    sessions: &mut Sessions,
    target: &str,
    len: usize,
    vs: Option<&str>,
    vs_addr: Option<&str>,
    q: &QueryOpts,
) -> Result<String> {
    let read = |s: &Session, t: &str| -> Result<Vec<Json>> {
        let width = s.call("info", json!({}), None)?.value["data"]["bits"]
            .as_u64()
            .unwrap_or(64)
            / 8;
        let n = len.div_ceil(usize::try_from(width).unwrap_or(8));
        let r = s.call(
            "mem_read",
            json!({"target": t, "as": "ptr", "n": n, "limit": 0}),
            None,
        )?;
        Ok(r.value["rows"].as_array().cloned().unwrap_or_default())
    };
    let here = app.db()?;
    let a = read(sessions.get_db(app, &here)?, target)?;
    let there = vs.map(|v| app.resolve(v)).transpose()?.unwrap_or(here);
    let b = read(sessions.get_db(app, &there)?, vs_addr.unwrap_or(target))?;
    let what = |r: Option<&Json>| -> Option<String> {
        let r = r?;
        r.get("target")
            .and_then(Json::as_str)
            .filter(|t| !t.starts_with("ext_")) // another image's code, unnamed here
            .map(str::to_string)
            .or_else(|| {
                (r["value"].as_str() == Some("00000000") || r["value"] == "0").then(|| "0".into())
            })
    };
    let mut rows = Vec::new();
    let mut unnamed = 0;
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (a.get(i), b.get(i));
        let (wx, wy) = (what(x), what(y));
        if wx.is_none() && wy.is_none() && x.is_some() && y.is_some() {
            unnamed += 1;
            continue;
        }
        if wx == wy {
            continue;
        }
        let pick =
            |r: Option<&Json>, k: &str| r.and_then(|r| r.get(k)).cloned().unwrap_or(Json::Null);
        rows.push(json!({
            "offset": pick(x.or(y), "offset"),
            "address": pick(x, "address"),
            "target": wx.map_or_else(|| pick(x, "value"), Json::from),
            "other_address": pick(y, "address"),
            "other_target": wy.map_or_else(|| pick(y, "value"), Json::from),
        }));
    }
    if unnamed > 0 {
        session::note(
            app.cli.quiet,
            &format!(
                "{unnamed} slots hold addresses nothing names on both sides (another image's): not compared"
            ),
        );
    }
    if rows.is_empty() {
        return Ok(super::message(app, "the pointers point to the same things"));
    }
    list_local(app, rows, q, false)
}

/// Where addresses here are in OTHER, another build of the binary: one
/// row each, in the order asked. A function is at its match (`how`:
/// `match`, or `slot`, a virtual method by its slot's discriminator); an
/// instruction at the one BinDiff matched (`insn`), or where the nearest
/// before it went (`near`); anything else by its symbol (`name`) or by
/// what the matched code refers to (`refs`).
fn diff_addr(
    app: &App,
    sessions: &mut Sessions,
    targets: &[String],
    vs: &str,
    q: &QueryOpts,
) -> Result<String> {
    let here = app.db()?;
    let there = app.resolve(vs)?;
    if here.idb == there.idb {
        return Err(usage("diff addr --vs OTHER: OTHER is this database"));
    }
    crate::plan::Plan::build(&q.to_plan(None), None, None)?; // a bad filter fails before the work
    let targets = super::read::stdin_targets(targets, "diff addr", "addresses")?;
    let r = sessions
        .get_db(app, &here)?
        .call("places", json!({"targets": targets}), None)?;
    let mut rows = r.value["rows"].as_array().cloned().unwrap_or_default();
    // of two caches' databases, the images they were opened for hold most
    // of what is asked; an address elsewhere takes the whole run
    let mut images = matches::opened(&here, &there);
    let inside = |r: &Json| {
        r["image"].as_str().map_or(here.cache.is_none(), |image| {
            images.iter().any(|i| i == image)
        })
    };
    if !rows.iter().all(|r| !r["error"].is_null() || inside(r)) {
        images.clear();
    }
    let p = matches::pair(app, sessions, &here, &there, &images)?;
    let ka = matches::vtable_keys(sessions.get_db(app, &here)?)?;
    let kb = matches::vtable_keys(sessions.get_db(app, &there)?)?;
    let (moved, _) = matches::moves(&p.matches, &ka, &kb);
    let moved: HashMap<u64, u64> = moved.into_iter().map(|(a, b, _)| (a, b)).collect();
    // one by structure alone, and not sure of it, would be a wrong address
    let by_a: HashMap<u64, &matches::Match> = p
        .matches
        .iter()
        .filter(|m| !m.weak())
        .map(|m| (m.a, m))
        .collect();
    let code = matches::Code::new(&p.matches);
    // a function's match: BinDiff's, unless its slot says another method
    let of = |f: u64| match (by_a.get(&f), moved.get(&f)) {
        (Some(m), Some(b)) if *b == m.b => (Some(*m), None),
        (_, Some(b)) => (None, Some(*b)),
        (m, None) => (m.copied(), None),
    };
    let hex = |v: &Json| u64::from_str_radix(v.as_str()?, 16).ok();
    let mut asks = Vec::new();
    for r in &mut rows {
        let (Some(ea), func) = (hex(&r["address"]), hex(&r["func"])) else {
            asks.push(json!({}));
            continue;
        };
        let (m, slot) = func.map_or((None, None), of);
        let inside = func.is_some_and(|f| f != ea);
        let (at, how) = match (m, slot, inside) {
            (Some(m), _, false) => (Some(m.b), "match"),
            (Some(m), _, true) => m
                .instruction(ea)
                .map_or((Some(m.near(ea)), "near"), |b| (Some(b), "insn")),
            (None, Some(b), false) => (Some(b), "slot"),
            (None, Some(b), true) => (Some(b), "near"),
            (None, None, _) => (None, ""),
        };
        if let Some(m) = m {
            r["similarity"] = round(m.similarity);
            r["confidence"] = round(m.confidence);
        }
        if at.is_some() {
            r["how"] = json!(how);
            if m.is_none_or(|m| m.changed) {
                r["changed"] = json!(true);
            }
            if m.is_some_and(|m| m.numbers) {
                r["numbers"] = json!(true);
            }
            if m.is_some_and(|m| m.renamed) {
                r["renamed"] = json!(true);
            }
        }
        // the references, as the instructions they are there
        let refs: Vec<Json> = r["refs"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|x| {
                let insn = x[0].as_u64()?;
                Some(json!([code.there(insn)?, x[1], x[2]]))
            })
            .collect();
        asks.push(json!({"address": at, "name": r["name"], "off": r["off"], "refs": refs}));
    }
    let found = sessions
        .get_db(app, &there)?
        .call("placed", json!({"places": asks}), None)?;
    let found = found.value["rows"].as_array().cloned().unwrap_or_default();
    let mut lost = 0;
    let rows: Vec<Json> = rows
        .iter()
        .zip(&found)
        .map(|(r, f)| {
            if f["address"].is_null() {
                lost += 1;
            }
            let how = if r["how"].is_null() {
                &f["how"]
            } else {
                &r["how"]
            };
            let sure = if f["share"].is_null() {
                &r["confidence"]
            } else {
                &f["share"]
            };
            json!({
                "input": input(r),
                "address": r["address"],
                "loc": r["loc"],
                "other_address": f["address"],
                "other": f["loc"],
                "how": if f["address"].is_null() { &Json::Null } else { how },
                "similarity": r["similarity"],
                "confidence": sure,
                "changed": r["changed"],
                "numbers": r["numbers"],
                "renamed": r["renamed"],
                "error": r["error"],
            })
        })
        .collect();
    if lost > 0 {
        session::note(
            app.cli.quiet,
            &format!(
                "{lost} of {} not found in {vs}: no `other_address` (-f 'not other_address')",
                rows.len()
            ),
        );
    }
    list_local(app, rows, q, false)
}

/// What was asked, when it isn't the address as printed.
fn input(r: &Json) -> Json {
    let plain = |v: &Json| {
        v.as_str().map(|s| {
            let s = s.to_ascii_lowercase();
            s.trim_prefix("0x").trim_start_matches('0').to_string()
        })
    };
    if plain(&r["input"]) == plain(&r["address"]) {
        Json::Null
    } else {
        r["input"].clone()
    }
}

/// A similarity or a confidence, to three places.
fn round(v: f64) -> Json {
    json!((v * 1000.0).round() / 1000.0)
}

/// Every function of both databases: matched (`other`, `similarity`,
/// `confidence`, `step`), or in one only (`only`).
fn diff_prog(app: &App, sessions: &mut Sessions, other: &str, q: &QueryOpts) -> Result<String> {
    let here = app.db()?;
    let there = app.resolve(other)?;
    if here.idb == there.idb {
        return Err(usage("diff prog --vs OTHER: OTHER is this database"));
    }
    crate::plan::Plan::build(&q.to_plan(None), None, None)?; // a bad filter fails before the work
    let quiet = app.cli.quiet;
    let images = scope(&here, &there, q);
    let p = matches::pair(app, sessions, &here, &there, &images)?;
    if !images.is_empty() {
        session::note(
            quiet,
            &format!(
                "matched the functions of {} alone (-f \"image ~ ''\": every image's, minutes for a kernelcache)",
                images.join(", ")
            ),
        );
    }
    let name = |m: &Items, a: u64| {
        m.get(&a)
            .map_or_else(|| format!("{a:08x}"), |i| i.name.clone())
    };
    let import = |m: &Items, a: u64| m.get(&a).is_some_and(|i| i.import);
    let image = |m: &Items, a: u64| m.get(&a).and_then(|i| i.image.clone());
    let mut rows = Vec::new();
    let (mut seen_a, mut seen_b) = (HashSet::new(), HashSet::new());
    let (mut weak, mut matched, mut changed, mut numbers) = (0, 0, 0, 0);
    for m in &p.matches {
        seen_a.insert(m.a);
        seen_b.insert(m.b);
        if import(&p.here, m.a) && import(&p.there, m.b) {
            continue; // an import on both sides: no code to compare
        }
        matched += 1;
        if m.changed {
            changed += 1;
        }
        if m.numbers {
            numbers += 1;
        }
        if m.weak() {
            weak += 1;
        }
        rows.push(json!({
            "name": name(&p.here, m.a),
            "address": format!("{:08x}", m.a),
            "image": image(&p.here, m.a).or_else(|| image(&p.there, m.b)),
            "other": name(&p.there, m.b),
            "other_address": format!("{:08x}", m.b),
            "similarity": round(m.similarity),
            "confidence": round(m.confidence),
            "changed": m.changed.then_some(true),
            "numbers": m.numbers.then_some(true),
            "renamed": m.renamed.then_some(true),
            "step": m.step,
        }));
    }
    let (mut only_a, mut only_b) = (0, 0);
    // an import is its name: one BinDiff left unmatched may be there too
    let imports = |m: &Items| -> HashSet<String> {
        m.values()
            .filter_map(|i| i.imported().map(str::to_string))
            .collect()
    };
    let (imports_a, imports_b) = (imports(&p.here), imports(&p.there));
    let shared = |i: &matches::Item, theirs: &HashSet<String>| {
        i.outside(&images) || i.imported().is_some_and(|n| theirs.contains(n))
    };
    for (a, i) in &p.here {
        if !(seen_a.contains(a) || shared(i, &imports_b)) {
            only_a += 1;
            rows.push(json!({"name": i.name, "address": format!("{a:08x}"), "image": i.image, "only": "this", "import": i.import.then_some(true)}));
        }
    }
    for (b, i) in &p.there {
        if !(seen_b.contains(b) || shared(i, &imports_a)) {
            only_b += 1;
            rows.push(json!({"other": i.name, "other_address": format!("{b:08x}"), "image": i.image, "only": "other", "import": i.import.then_some(true)}));
        }
    }
    // the interesting first: one side only, then the changed, least alike first
    // (then by address: a page's rows are the same in the next run)
    rows.sort_by(|x, y| {
        let k = |r: &Json| {
            (
                r.get("only").is_none(),
                r["changed"] != true,
                r["numbers"] == true,
                r["similarity"].as_f64().unwrap_or(0.0),
            )
        };
        let at = |r: &Json| {
            ["address", "other_address"].map(|k| r[k].as_str().unwrap_or("~").to_string())
        };
        k(x).partial_cmp(&k(y))
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| at(x).cmp(&at(y)))
    });
    session::note(
        quiet,
        &format!(
            "{matched} matched ({changed} changed{}), {only_a} only here, {only_b} only in {other}{}",
            if numbers > 0 {
                format!(", {numbers} of them in numbers alone: -f 'changed AND NOT numbers'")
            } else {
                String::new()
            },
            if weak > 0 {
                format!(
                    "; {weak} matched by structure alone with confidence < 0.5: check them (-f 'confidence < 0.5')"
                )
            } else {
                String::new()
            }
        ),
    );
    let mut q = q.clone();
    one_sided(&p, &images, &mut rows, &mut q)?;
    if images.len() == 1 {
        q.fields.get_or_insert_with(|| "-image".into()); // each row's the one asked for
    }
    list_local(app, rows, &q, true)
}

/// The kernelcache file `name` is, or the one its database was made from
/// (`None`: this database's): its input, else the copy beside it.
fn kernelcache(app: &App, name: Option<&str>) -> Result<PathBuf> {
    let is = |p: &PathBuf| crate::kc::loader(p).is_some();
    if let Some(n) = name.filter(|n| app.ws.alias(n).is_none()) {
        let file = app.cwd.join(n);
        if is(&file) {
            return Ok(file);
        }
    }
    let db = name.map_or_else(|| app.db(), |n| app.resolve(n))?;
    if is(&db.input) {
        return Ok(db.input);
    }
    if let Some(i) = store::input_of(&db.idb).filter(|i| !i.gone && is(&i.path)) {
        return Ok(i.path);
    }
    // `KC` beside `KC.i64` and `KC.AGXG15C.i64`
    let mut file = db.idb.clone();
    while file.extension().is_some() {
        file.set_extension("");
        if is(&file) {
            return Ok(file);
        }
    }
    Err(usage(format!(
        "{} is not a kernelcache, and no kernelcache is where its database was made from or beside it: diff images compares two files (diff prog: any two databases)",
        name.map_or_else(|| db.input.display().to_string(), str::to_string)
    )))
}

/// Which images of a kernelcache another build changed, the most changed
/// first, or the functions of one it did.
fn diff_images(app: &App, other: &str, image: Option<&str>, q: &QueryOpts) -> Result<String> {
    crate::plan::Plan::build(&q.to_plan(None), None, None)?; // a bad filter fails before the work
    let (here, there) = (
        kernelcache(app, app.cli.db.as_deref())?,
        kernelcache(app, Some(other))?,
    );
    if here.canonicalize().ok() == there.canonicalize().ok() {
        return Err(usage("diff images --vs OTHER: OTHER is this kernelcache"));
    }
    let (a, b) = std::thread::scope(|s| {
        let a = s.spawn(|| Cache::read(&here));
        let b = Cache::read(&there);
        (a.join().expect("a reader panicked"), b)
    });
    let (a, b) = (a?, b?);
    let (both, only_a, only_b) = kcdiff::images(&a, &b);
    if let Some(name) = image {
        let all: Vec<&str> = both.iter().chain(&only_a).chain(&only_b).copied().collect();
        let name = *crate::kc::named(&all, |n| n, name)?;
        return one_image(
            app,
            name,
            kcdiff::compare(a.functions(name), b.functions(name)),
            other,
            q,
        );
    }
    let mut rows = Vec::new();
    for (name, c) in compared(&a, &b, &both) {
        let numbers = c
            .changed
            .iter()
            .filter(|(_, _, c)| matches!(c, Change::Numbers(_)))
            .count();
        let changed = c.changed.len() - numbers;
        if c.changed.is_empty() && c.only_a.is_empty() && c.only_b.is_empty() {
            continue;
        }
        rows.push(json!({
            "image": name,
            "changed": changed,
            "numbers": numbers,
            "only_here": c.only_a.len(),
            "only_there": c.only_b.len(),
            "functions": c.changed.len() + c.only_a.len() + c.same,
        }));
    }
    let differ = rows.len();
    let most = |r: &Json| {
        let n = |k: &str| r[k].as_u64().unwrap_or(0);
        (
            n("changed") + n("only_here") + n("only_there"),
            n("numbers"),
        )
    };
    rows.sort_by_key(|r| std::cmp::Reverse(most(r))); // then by name, as they came
    for (names, only, cache) in [(&only_a, "this", &a), (&only_b, "other", &b)] {
        for name in names {
            rows.push(
                json!({"image": name, "only": only, "functions": cache.functions(name).len()}),
            );
        }
    }
    session::note(
        app.cli.quiet,
        &format!(
            "{} images in both: {differ} differ, {} have the same code (what it reads, strings and tables, isn't compared); `rda diff images IMAGE --vs {}` lists one's functions",
            both.len(),
            both.len() - differ,
            session::shell_word(other)
        ),
    );
    list_local(app, rows, q, true)
}

/// Each of `images` compared, in order, several at a time.
fn compared<'a>(a: &Cache, b: &Cache, images: &[&'a str]) -> Vec<(&'a str, Compared)> {
    let next = AtomicUsize::new(0);
    let workers = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(8);
    let mut out: Vec<(usize, Compared)> = std::thread::scope(|s| {
        let work = || {
            let mut mine = Vec::new();
            loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(name) = images.get(i) else {
                    return mine;
                };
                mine.push((i, kcdiff::compare(a.functions(name), b.functions(name))));
            }
        };
        let threads: Vec<_> = (0..workers).map(|_| s.spawn(work)).collect();
        let done = threads
            .into_iter()
            .map(|t| t.join().expect("a comparison panicked"));
        done.flatten().collect()
    });
    out.sort_by_key(|(i, _)| *i);
    out.into_iter().map(|(i, c)| (images[i], c)).collect()
}

/// The functions of one image that differ: those one side has alone, then
/// the least alike.
fn one_image(app: &App, name: &str, c: Compared, other: &str, q: &QueryOpts) -> Result<String> {
    let label = |f: &Function| {
        f.name
            .as_deref()
            .map_or_else(|| format!("sub_{:X}", f.address), readable)
    };
    let at = |f: &Function| format!("{:08x}", f.address);
    let mut rows = Vec::new();
    for f in &c.only_a {
        rows.push(json!({"name": label(f), "address": at(f), "only": "this", "size": f.size()}));
    }
    for f in &c.only_b {
        rows.push(
            json!({"other": label(f), "other_address": at(f), "only": "other", "size": f.size()}),
        );
    }
    let (n, same) = (c.changed.len(), c.same);
    let mut changed: Vec<_> = c
        .changed
        .into_iter()
        .map(|(f, g, how)| {
            (
                matches!(how, Change::Numbers(_)),
                f.similarity(&g),
                f,
                g,
                how,
            )
        })
        .collect();
    changed.sort_by(|x, y| x.0.cmp(&y.0).then(x.1.total_cmp(&y.1)));
    for (_, similarity, f, g, how) in changed {
        let numbers = match &how {
            Change::Numbers(n) => {
                let mut said: Vec<String> = n
                    .iter()
                    .take(4)
                    .map(|(a, b)| format!("{a} -> {b}"))
                    .collect();
                if n.len() > 4 {
                    said.push(format!("… {} more", n.len() - 4));
                }
                Some(said.join(", "))
            }
            _ => None,
        };
        rows.push(json!({
            "name": label(&f),
            "address": at(&f),
            "other": Some(label(&g)).filter(|g| f.name.is_none() || *g != label(&f)),
            "other_address": at(&g),
            "similarity": round(similarity),
            "changed": match how { Change::Code => "code", Change::Calls => "calls", Change::Numbers(_) => "numbers" },
            "numbers": numbers,
            "size": f.size(),
        }));
    }
    session::note(
        app.cli.quiet,
        &format!(
            "{name}: {same} functions the same, {n} changed, {} only here, {} only in {other}",
            c.only_a.len(),
            c.only_b.len()
        ),
    );
    list_local(app, rows, q, true)
}

/// A symbol as rda prints it: a C++ one demangled, without parameters, and
/// with what a compiler adds to a copy (`.cold.1`).
fn readable(symbol: &str) -> String {
    let options = cpp_demangle::DemangleOptions::new()
        .no_params()
        .no_return_type();
    let base = symbol.strip_suffix("_vfpthunk_").unwrap_or(symbol);
    let base = base.split_once('.').map_or(base, |(b, _)| b);
    base.strip_prefix('_')
        .filter(|s| s.starts_with("_Z"))
        .and_then(|s| cpp_demangle::Symbol::new(s).ok())
        .and_then(|s| s.demangle_with_options(&options).ok())
        .map_or_else(
            || symbol.to_string(),
            |name| format!("{name}{}", &symbol[base.len()..]),
        )
}

/// Beside a cache's database, a single binary's functions have no image: a
/// filter on `image` says which of the cache's to match, so a function only
/// the binary has passes it for any of those it was compared with. Applies
/// `q`'s filter to `rows` when that is so.
fn one_sided(
    p: &matches::Pair,
    images: &[String],
    rows: &mut Vec<Json>,
    q: &mut QueryOpts,
) -> Result<()> {
    let of =
        |m: &Items| -> BTreeSet<String> { m.values().filter_map(|i| i.image.clone()).collect() };
    let (a, b) = (of(&p.here), of(&p.there));
    let Some(f) = q.filter().filter(|_| a.is_empty() != b.is_empty()) else {
        return Ok(());
    };
    let f = crate::filter::Filter::parse(&f)?;
    if !f.fields().contains(&"image") {
        return Ok(());
    }
    let any: Vec<String> = a.into_iter().chain(b).collect();
    let compared = if images.is_empty() { &any } else { images };
    let mut out = Vec::new();
    for mut r in std::mem::take(rows) {
        if let Json::Object(m) = &mut r {
            m.retain(|_, v| !v.is_null());
        }
        let mut passes = f.keeps(&r)?;
        if r.get("image").is_none() {
            let mut t = r.clone();
            for i in compared {
                t["image"] = json!(i);
                passes = passes || f.keeps(&t)?;
            }
        }
        if passes {
            out.push(r);
        }
    }
    *rows = out;
    q.filter.clear();
    Ok(())
}

/// What `diff prog` matches of two caches' databases: the image `-f
/// 'image = X'` names; every image's with any other filter on `image`; else
/// the images they were opened for.
fn scope(here: &Db, there: &Db, q: &QueryOpts) -> Vec<String> {
    let filter = q
        .filter()
        .and_then(|f| crate::filter::Filter::parse(&f).ok());
    match filter {
        Some(f) if f.fields().contains(&"image") => f.required("image").into_iter().collect(),
        _ => matches::opened(here, there),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_c_masks_build_details() {
        let a = "  __int64 v12; // [xsp+38h] [xbp+8h]\n  v12 = sub_FFFFFE0008EA3980(qword_FFFFFE0007C4E0B0, 0xFFFFFE0007C4E0B0LL, 0x10);\n  return v12 + v3;";
        let b = "  __int64 v7; // [xsp+28h]\n  v7 = sub_FFFFFE0008EB0000(qword_FFFFFE0007C50000, 0xFFFFFE0007C50000LL, 0x10);\n  return v7 + v9;";
        assert_eq!(normal_c(a), normal_c(b));
        assert!(
            normal_c(a).contains("sub_*(qword_*, 0x*, 0x10)"),
            "{}",
            normal_c(a)
        );
        assert_ne!(
            normal_c("x = 0x10;"),
            normal_c("x = 0x20;"),
            "small constants stay"
        );
    }
}
