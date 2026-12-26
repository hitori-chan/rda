//! `diff images`: two kernelcaches, image by image, from their files.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value as Json, json};

use crate::app::App;
use crate::cli::QueryOpts;
use crate::cmds::matches::round;
use crate::cmds::{list_local, usage};
use crate::error::Result;
use crate::kcdiff::{self, Cache, Change, Compared, Function};
use crate::say;
use crate::store;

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
pub(super) fn diff_images(
    app: &App,
    other: &str,
    image: Option<&str>,
    q: &QueryOpts,
) -> Result<String> {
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
    say::note(
        app.cli.quiet,
        &format!(
            "{} images in both: {differ} differ, {} have the same code (what it reads, strings and tables, isn't compared); `rda diff images IMAGE --vs {}` lists one's functions",
            both.len(),
            both.len() - differ,
            say::shell_word(other)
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
            "similarity": json!(round(similarity)),
            "changed": match how { Change::Code => "code", Change::Calls => "calls", Change::Numbers(_) => "numbers" },
            "numbers": numbers,
            "size": f.size(),
        }));
    }
    say::note(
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
