//! `diff addr`: where the other build has an address.

use serde_json::{Value as Json, json};

use crate::app::App;
use crate::cli::QueryOpts;
use crate::cmds::matches::{self, round};
use crate::cmds::{Sessions, list_local, usage};
use crate::error::Result;
use crate::say;

/// Where addresses here are in OTHER, another build of the binary: one
/// row each, in the order asked. A function is at its match (`how`:
/// `match`, or `slot`, a virtual method by its slot's discriminator); an
/// instruction at the one matched with it (`insn`), or where the nearest
/// before it went (`near`); anything else by its symbol (`name`) or by
/// what the matched code refers to (`refs`).
pub(super) fn diff_addr(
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
    let targets = crate::cmds::read::stdin_targets(targets, "diff addr", "addresses")?;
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
    let code = matches::Code::new(&p.matches);
    let hex = |v: &Json| u64::from_str_radix(v.as_str()?, 16).ok();
    let mut asks = Vec::new();
    for r in &mut rows {
        let (Some(ea), func) = (hex(&r["address"]), hex(&r["func"])) else {
            asks.push(json!({}));
            continue;
        };
        // one not sure of its match would be a wrong address
        let m = func.and_then(|f| p.of(f)).filter(|m| !m.weak());
        let at = m.map(|m| {
            let (at, how) = if func == Some(ea) {
                (m.b, matches::how(m))
            } else {
                m.instruction(ea)
                    .map_or_else(|| (m.near(ea), "near"), |b| (b, "insn"))
            };
            r["how"] = json!(how);
            r["similarity"] = json!(round(m.similarity));
            r["confidence"] = json!(round(m.confidence));
            for (k, yes) in [
                ("changed", m.changed),
                ("numbers", m.numbers),
                ("renamed", m.renamed),
            ] {
                if yes {
                    r[k] = json!(true);
                }
            }
            at
        });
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
        say::note(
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
