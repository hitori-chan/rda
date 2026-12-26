//! Comparisons with OTHER, another database: an alias or a path, as `-d`
//! takes. `diff prog` (every function) is here, the others in the parts.

mod addr;
mod data;
mod functions;
mod images;

use std::collections::BTreeSet;

use serde_json::{Value as Json, json};

use super::matches;
use super::{Sessions, list_local, usage};
use crate::app::App;
use crate::cli::{DiffCmd, QueryOpts};
use crate::error::Result;
use crate::say;
use crate::store::Db;

use addr::diff_addr;
use data::{diff_data, diff_ptrs};
use functions::{diff_fn, diff_tree};
use images::diff_images;

pub use functions::normal_c;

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
        say::note(
            quiet,
            &format!(
                "matched the functions of {} alone (-f \"image ~ ''\": every image's, minutes for a kernelcache)",
                images.join(", ")
            ),
        );
    }
    let mut rows = p.rows();
    let n = p.counts();
    let only = |side: &str| rows.iter().filter(|r| r["only"] == side).count();
    let numbers = if n.numbers > 0 {
        format!(
            ", {} of them in numbers alone: -f 'changed AND NOT numbers'",
            n.numbers
        )
    } else {
        String::new()
    };
    let weak = if n.weak > 0 {
        format!(
            "; {} matched with confidence < 0.5: check them (-f 'confidence < 0.5')",
            n.weak
        )
    } else {
        String::new()
    };
    say::note(
        quiet,
        &format!(
            "{} matched ({} changed{numbers}), {} only here, {} only in {other}{weak}",
            n.matched,
            n.changed,
            only("this"),
            only("other"),
        ),
    );
    let mut q = q.clone();
    one_sided(&p, &images, &mut rows, &mut q)?;
    if images.len() == 1 {
        q.fields.get_or_insert_with(|| "-image".into()); // each row's the one asked for
    }
    list_local(app, rows, &q, true)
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
    let of = |s: &matches::Side| -> BTreeSet<String> {
        s.functions.iter().filter_map(|f| f.image.clone()).collect()
    };
    let (a, b) = (of(&p.here), of(&p.there));
    let Some(f) = q.filter().filter(|_| a.is_empty() != b.is_empty()) else {
        return Ok(());
    };
    let f = rda_common::filter::Filter::parse(&f)?;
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
        .and_then(|f| rda_common::filter::Filter::parse(&f).ok());
    match filter {
        Some(f) if f.fields().contains(&"image") => f.required("image").into_iter().collect(),
        _ => matches::opened(here, there),
    }
}
