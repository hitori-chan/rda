//! `diff fn`: two functions' C, or those of all they call.

use std::collections::HashMap;

use rda_common::textdiff;
use serde_json::{Value as Json, json};

use super::sides;
use crate::app::App;
use crate::cli::QueryOpts;
use crate::cmds::matches::round;
use crate::cmds::{Sessions, list_local};
use crate::error::{Error, Result};
use crate::say;
use crate::session::Session;
use crate::store::Db;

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
        similarity: json!(round(if total == 0 {
            1.0
        } else {
            2.0 * same as f64 / total as f64
        })),
        added: count(|o| matches!(o, textdiff::Op::Add(_))),
        removed: count(|o| matches!(o, textdiff::Op::Del(_))),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn diff_fn(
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
            let (f, vs) = (say::shell_word(target), say::shell_word(v));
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
        return crate::cmds::object(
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
    let (a, b): (Vec<&str>, Vec<&str>) = (a.lines().collect(), b.lines().collect());
    let hunks = textdiff::hunks(&a, &b, &textdiff::diff(&a, &b), context);
    if hunks.is_empty() {
        return Ok("no difference\n".into()); // text, as a diff is
    }
    let (from, to) = (label(&here, &name_a), label(&there, &name_b));
    let out = format!("--- {from}\n+++ {to}\n{}\n", hunks.join("\n"));
    Ok(say::printable(&out)) // a comment in the C may be the binary's text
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
    crate::cmds::read::each_function(s, "dec", m, &targets, |v| {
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
pub(super) fn diff_tree(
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
    say::note(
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
