//! `rda prune`: what rda's store keeps that nothing needs.
//!
//! Always: previous saves (`<idb>.prev`: an IDA process that exits idle
//! saves unchecked, so the save before is kept until the next one opens),
//! each deleted once IDA opens the save after it; folders a first open
//! that failed left; the C and the indexes kept past an IDA process
//! (`persist.py`), and the matches of `diff`, for a save that is no longer
//! its database's, or a database that is gone. `--gone`: the databases
//! whose input is gone.
//! `--unused DAYS`: the databases no command used for DAYS days, and the
//! copies set aside that long ago. A database open in IDA stays, and one
//! that holds work unless `--force`.
//!
//! It lists them, then asks on a terminal; elsewhere only `--yes` deletes.
//! Each database and save that goes is a line in the store's log
//! (`store::log_deleted`).

use std::collections::{BTreeMap, HashSet};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde_json::json;

use super::{list_local, message, open};
use crate::app::App;
use crate::cli::QueryOpts;
use crate::error::{Error, Result};
use crate::render::size_text;
use crate::session;
use crate::store;
use crate::{idacheck, interrupt, nexus, workspace};

const DAY: u64 = 86_400;

/// A folder with no database in it is a failed first open's once nothing
/// has touched it for this long (a first open in progress writes in it).
const FOLDER_AGE: Duration = Duration::from_secs(3600);

/// One thing deleted (or, with `--dry-run`, that would be).
struct Gone {
    path: PathBuf,
    /// `database`, `prev`, `crash`, `damaged`, `replaced`, `folder`, `c`,
    /// `diff`, `export`, `check`.
    kind: &'static str,
    size: u64,
    why: String,
    alias: Option<String>,
}

/// What to delete beside what always goes.
#[derive(Clone, Copy)]
pub struct What {
    pub gone: bool,
    pub unused: Option<u64>,
    pub force: bool,
}

pub fn prune(app: &App, what: What, dry_run: bool, yes: bool) -> Result<String> {
    interrupt::install(); // Ctrl-C stops it between steps, not in one
    if yes {
        let (out, kept) = sweep(app, what, None, false)?;
        return report(app, what, out, kept, summary);
    }
    let (out, kept) = sweep(app, what, None, true)?;
    if dry_run || out.is_empty() {
        return report(app, what, out, kept, would);
    }
    if !(std::io::stdin().is_terminal() && std::io::stderr().is_terminal()) {
        return report(app, what, out, kept, |out| {
            format!("{}; --yes deletes them", would(out))
        });
    }
    let listed: HashSet<PathBuf> = out.iter().map(|g| g.path.clone()).collect();
    let (size, all) = counted(&out);
    let question = format!("this frees {size}: {all} ({CHECKED})");
    session::say(&rows(app, out)?);
    for k in kept {
        session::note(false, &k);
    }
    session::note(false, &question);
    session::say("Delete them? [y/N] ");
    let mut answer = String::new();
    let read = std::io::stdin().read_line(&mut answer);
    if interrupt::requested() {
        return Err(Error::Interrupted);
    }
    if read.is_err() || !["y", "yes"].contains(&answer.trim().to_lowercase().as_str()) {
        return Ok(message(app, "nothing was deleted"));
    }
    let (out, kept) = sweep(app, what, Some(&listed), false)?;
    report(app, what, out, kept, summary)
}

/// What goes, and what stays and why. `dry_run`: nothing is deleted, nor
/// checked. `listed`: of databases, saves and folders, only those (what a
/// person said yes to); a cache kept for one of them goes with it.
fn sweep(
    app: &App,
    What {
        gone,
        unused,
        force,
    }: What,
    listed: Option<&HashSet<PathBuf>>,
    dry_run: bool,
) -> Result<(Vec<Gone>, Vec<String>)> {
    let asked = |p: &Path| listed.is_none_or(|l| l.contains(p));
    let live = nexus::instances();
    let is_open = |idb: &Path| opened(&live, idb);
    // the workspace's aliases, by the database they name
    let aliases: BTreeMap<PathBuf, String> = app
        .ws
        .dbs
        .iter()
        .filter_map(|(a, e)| store::locate_entry(e).ok().map(|db| (db.idb, a.clone())))
        .collect();
    let label = |idb: &Path| {
        aliases
            .get(idb)
            .cloned()
            .unwrap_or_else(|| idb.display().to_string())
    };
    let mut out: Vec<Gone> = Vec::new();
    let mut kept: Vec<String> = Vec::new();

    // databases: whose input is gone, or no command used for long
    let mut doomed: Vec<(PathBuf, String, bool)> = Vec::new();
    for idb in store::all() {
        let input = store::input_of(&idb);
        if gone && let Some(i) = input.as_ref().filter(|i| i.gone) {
            doomed.push((
                idb,
                format!("its input is gone: {}", i.path.display()),
                true,
            ));
        } else if let Some(days) = unused {
            let n = days_since(store::last_used(&idb));
            if n >= days {
                doomed.push((idb, format!("unused {n} days"), false));
            }
        }
    }
    doomed.retain(|(idb, _, _)| asked(idb));
    // a cache's base after the databases made from it
    doomed.sort_by_key(|(idb, _, _)| store::base_of(idb).is_some());
    let doomed_in = |dir: &Path, doomed: &[(PathBuf, String, bool)]| {
        doomed
            .iter()
            .filter(|(i, _, _)| i.parent() == Some(dir))
            .count()
    };
    let total = doomed.len();
    for (n, (idb, why, input_gone)) in doomed.iter().enumerate() {
        if interrupt::requested() {
            return Err(stopped(&out, &kept));
        }
        let name = label(idb);
        if is_open(idb) {
            kept.push(format!(
                "kept {name} ({why}): it is open in IDA (`rda -d {} close`, then prune again)",
                session::shell_word(&name)
            ));
            continue;
        }
        let seen = open::saved_at(idb);
        if !force && !dry_run {
            session::note(
                app.cli.quiet,
                &format!(
                    "opening {name} to see whether it holds work ({} of {total})",
                    n + 1
                ),
            );
            let db = store::locate(idb)?;
            match open::work_in(app, &db) {
                Ok(None) => {}
                Err(Error::Interrupted) => return Err(stopped(&out, &kept)),
                Ok(Some(work)) => {
                    kept.push(format!(
                        "kept {name} ({why}): it holds work ({}): {}; --force deletes it anyway{}",
                        work.what,
                        work.kept_by(&name),
                        work.shown("\n    ")
                    ));
                    continue;
                }
                Err(e) => {
                    kept.push(format!(
                        "kept {name} ({why}): it cannot be opened to see whether it holds work ({e}); --force deletes it anyway"
                    ));
                    continue;
                }
            }
        }
        let size = if dry_run {
            // its folder goes too when every database in it does
            let dir = idb.parent().unwrap_or(Path::new("/"));
            let in_dir = store::all()
                .iter()
                .filter(|i| i.parent() == Some(dir))
                .count();
            let last = doomed[n + 1..]
                .iter()
                .all(|(i, _, _)| i.parent() != Some(dir));
            let own = store::own_bytes(idb);
            if last && doomed_in(dir, &doomed) == in_dir {
                let all_own: u64 = doomed
                    .iter()
                    .filter(|(i, _, _)| i.parent() == Some(dir))
                    .map(|(i, _, _)| store::own_bytes(i))
                    .sum();
                own + store::size_of(dir).saturating_sub(all_own)
            } else {
                own
            }
        } else {
            // it may have been opened since the list was made
            let _claim = match open::still_free(idb, seen) {
                Ok(c) => c,
                Err(e) => {
                    kept.push(format!("kept {name} ({why}): {e}"));
                    continue;
                }
            };
            let input = store::input_of(idb).map(|i| i.path);
            let freed = store::remove_idb(idb)?;
            store::log_deleted("database", idb, input.as_deref(), freed, why);
            let _ = std::fs::remove_file(open::map_path(idb));
            freed
        };
        let alias = aliases.get(idb).cloned();
        if let (Some(a), true, false) = (&alias, *input_gone, dry_run)
            && workspace::remove(&app.ws.alias_file(&app.cwd), a)?
        {
            // nothing can build it again: the alias names nothing now (a
            // shared .rda.toml's stays as it is)
            kept.push(format!("forgot the alias {a}: its input is gone"));
        }
        out.push(Gone {
            path: idb.clone(),
            kind: "database",
            size,
            why: why.clone(),
            alias,
        });
    }

    // previous saves: each once IDA opens the save after it
    let mut prevs = Vec::new();
    for idb in store::all() {
        let p = store::prev(&idb);
        if !p.is_file() || is_open(&idb) || !asked(&p) {
            continue; // an open one's goes when the process's next save is checked
        }
        match store::prev_bytes(&idb) {
            0 if !dry_run => drop(std::fs::remove_file(&p)), // a second name of the save
            0 => {}
            bytes => prevs.push((idb, p, bytes)),
        }
    }
    let opts = app.opts()?;
    let n = prevs.len();
    for (i, (idb, p, bytes)) in prevs.into_iter().enumerate() {
        if interrupt::requested() {
            return Err(stopped(&out, &kept));
        }
        let why = if dry_run {
            "once IDA opens the save after it"
        } else {
            let name = aliases.get(&idb).cloned();
            let name = name.unwrap_or_else(|| store::name_of(&idb));
            let size = std::fs::metadata(&idb).map_or(0, |m| m.len());
            session::note(
                app.cli.quiet,
                &format!(
                    "{} of {n}: checking that IDA opens the last save of {name} ({}), before the one before it goes",
                    i + 1,
                    crate::render::size_text(size)
                ),
            );
            let checked = idacheck::check(&idb, &opts.nexus, opts.spawn_wait);
            if interrupt::requested() {
                // its IDA got the Ctrl-C too: what it said is not the save's
                return Err(stopped(&out, &kept));
            }
            match checked {
                Ok(c) if c.ok() => {
                    std::fs::remove_file(&p)
                        .map_err(|e| Error::Other(format!("{}: {e}", p.display())))?;
                    let why = "IDA opens the save after it";
                    store::log_deleted("prev", &p, None, bytes, why);
                    why
                }
                Ok(c) => {
                    kept.push(format!(
                        "kept {}: IDA cannot open the save after it ({}), which the next command on it replaces with this one",
                        p.display(),
                        c.summary()
                    ));
                    continue;
                }
                Err(e) => {
                    kept.push(format!(
                        "kept {}: the save after it was not checked ({e})",
                        p.display()
                    ));
                    continue;
                }
            }
        };
        out.push(Gone {
            alias: aliases.get(&idb).cloned(),
            path: p,
            kind: "prev",
            size: bytes,
            why: why.into(),
        });
    }

    // copies set aside long ago
    if let Some(days) = unused {
        for idb in store::all() {
            for a in store::aside(&idb) {
                let n = days_since(std::fs::metadata(&a).and_then(|m| m.modified()).ok());
                if n < days || !asked(&a) {
                    continue;
                }
                let name = a.file_name().map(|n| n.to_string_lossy().into_owned());
                let kind = store::ASIDE
                    .into_iter()
                    .find(|k| {
                        name.as_deref()
                            .is_some_and(|n| n.contains(&format!(".i64.{k}-")))
                    })
                    .unwrap_or("crash");
                let size = store::size_of(&a);
                if !dry_run {
                    let r = if a.is_dir() {
                        std::fs::remove_dir_all(&a)
                    } else {
                        std::fs::remove_file(&a)
                    };
                    r.map_err(|e| Error::Other(format!("{}: {e}", a.display())))?;
                    store::log_deleted(kind, &a, None, size, &format!("set aside {n} days ago"));
                }
                out.push(Gone {
                    alias: aliases.get(&idb).cloned(),
                    path: a,
                    kind,
                    size,
                    why: format!("set aside {n} days ago"),
                });
            }
        }
    }

    // folders a failed first open left
    for dir in store::empty_folders(FOLDER_AGE) {
        if !asked(&dir)
            || live
                .iter()
                .any(|i| Path::new(&i.idb_path).parent() == Some(dir.as_path()))
        {
            continue;
        }
        let size = if dry_run {
            store::size_of(&dir)
        } else {
            store::remove_folder(&dir)?
        };
        out.push(Gone {
            path: dir,
            kind: "folder",
            size,
            why: "no database in it (a first open that failed)".into(),
            alias: None,
        });
    }
    // the C and matches kept for a save no process will open again, and
    // the copies of an interrupted check or `export --fresh`
    let mut left = stale_builds(&is_open);
    for (kind, why) in [
        ("check", "a save's copy, of a check that was stopped"),
        (
            "fresh",
            "an analysis for an `export --fresh` that was stopped",
        ),
    ] {
        let dirs = crate::idacheck::leftovers(kind).into_iter();
        left.extend(dirs.filter(|d| !holds_open(d, &is_open)).map(|dir| Kept {
            dir,
            kind,
            idb: None,
            why: why.into(),
        }));
    }
    for Kept {
        dir,
        kind,
        idb,
        why,
    } in left
    {
        let size = store::size_of(&dir);
        if !dry_run {
            std::fs::remove_dir_all(&dir)
                .map_err(|e| Error::Other(format!("{}: {e}", dir.display())))?;
        }
        out.push(Gone {
            alias: idb.as_ref().and_then(|i| aliases.get(i).cloned()),
            path: dir,
            kind,
            size,
            why,
        });
    }
    if !dry_run {
        store::tidy_index();
    }
    Ok((out, kept))
}

/// The answer: what went (or would: `last` says which, in the last line).
fn report(
    app: &App,
    what: What,
    out: Vec<Gone>,
    kept: Vec<String>,
    last: impl Fn(&[Gone]) -> String,
) -> Result<String> {
    for k in kept {
        session::note_after(&k);
    }
    if !app.cli.quiet {
        if !out.is_empty() {
            session::note_after(&last(&out));
        }
        if let Some(more) = more(what, &out) {
            session::note_after(&more);
        }
    }
    if out.is_empty() {
        return Ok(message(app, "nothing to prune"));
    }
    rows(app, out)
}

fn rows(app: &App, out: Vec<Gone>) -> Result<String> {
    let rows = out
        .into_iter()
        .map(|g| {
            json!({
                "kind": g.kind,
                "size": g.size,
                "database": g.alias,
                "why": g.why,
                "path": g.path.display().to_string(),
            })
        })
        .collect();
    list_local(app, rows, &QueryOpts::default(), false)
}

fn opened(live: &[nexus::Instance], idb: &Path) -> bool {
    let key = nexus::idb_key(idb);
    live.iter().any(|i| i.idb_key == key) || store::held(idb)
}

fn days_since(t: Option<SystemTime>) -> u64 {
    t.and_then(|t| t.elapsed().ok())
        .map_or(0, |d| d.as_secs() / DAY)
}

/// Something rda keeps in its cache that nothing will read again.
struct Kept {
    dir: PathBuf,
    kind: &'static str,
    idb: Option<PathBuf>,
    why: String,
}

/// Whether an IDA process has a database in `dir`: one outlives the rda
/// that started it.
fn holds_open(dir: &Path, is_open: &dyn Fn(&Path) -> bool) -> bool {
    let files = std::fs::read_dir(dir).into_iter().flatten().flatten();
    files
        .map(|e| e.path())
        .any(|p| p.extension().is_some_and(|e| e == "i64") && is_open(&p))
}

/// What `persist.py` kept (`<cache>/rda/<kind>/<key>/meta.json`), and the
/// matches and exports `diff` did (`diff/<key>-<key>/meta.json`,
/// `export/<key>/meta.json`), that no command will
/// read again: a database of theirs is gone, or was saved since (by another
/// process than the one that wrote them, or after a change). A folder with
/// no record, a writer's that stopped, once old.
fn stale_builds(is_open: &dyn Fn(&Path) -> bool) -> Vec<Kept> {
    let mut out = Vec::new();
    let two = &[("idb", "stamp"), ("other", "other_stamp")][..];
    let kept = store::KEPT.map(|(dir, kind, what)| (dir, kind, what, &two[..1]));
    for (sub, kind, what, of) in kept.into_iter().chain([
        ("diff", "diff", "the matches", two),
        (
            super::matches::EXPORTS,
            "export",
            "BinExport's file",
            &two[..1],
        ),
    ]) {
        let root = crate::pkg::cache_dir().join(sub);
        for e in std::fs::read_dir(root).into_iter().flatten().flatten() {
            let dir = e.path();
            let meta: Option<serde_json::Value> = std::fs::read(dir.join("meta.json"))
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok());
            let Some(m) = meta else {
                let old = std::fs::metadata(&dir)
                    .and_then(|md| md.modified())
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|age| age >= FOLDER_AGE);
                if old {
                    out.push(Kept {
                        dir,
                        kind,
                        idb: None,
                        why: "no record of the save it is for".into(),
                    });
                }
                continue;
            };
            let stale = of.iter().find_map(|(name, stamp)| {
                let idb = PathBuf::from(m[*name].as_str().unwrap_or_default());
                let why = if !idb.is_file() {
                    format!("its database is gone: {}", idb.display())
                } else if store::save_stamp(&idb).is_some_and(|s| s == m[*stamp]) || is_open(&idb) {
                    return None;
                } else {
                    format!("{what} of an older save of {}", idb.display())
                };
                Some((idb, why))
            });
            if let Some((idb, why)) = stale {
                out.push(Kept {
                    dir,
                    kind,
                    idb: Some(idb),
                    why,
                });
            }
        }
    }
    out
}

/// Ctrl-C: the prune stops where it is; what it deleted and kept before
/// is said (stdout gets nothing), and the next prune goes on from there.
fn stopped(out: &[Gone], kept: &[String]) -> Error {
    for k in kept {
        session::note(false, k);
    }
    if !out.is_empty() {
        session::note(
            false,
            &format!("stopped (Ctrl-C); before it, {}", summary(out)),
        );
    }
    Error::Interrupted
}

/// The last line: what went, by kind.
fn summary(out: &[Gone]) -> String {
    let (size, what) = counted(out);
    format!("freed {size}: {what}")
}

/// What is looked at before each goes.
const CHECKED: &str =
    "a previous save goes once the save after it opens, a database only if it holds no work";

/// The last line of a dry run: what would go.
fn would(out: &[Gone]) -> String {
    let (size, what) = counted(out);
    format!("would free {size}: {what}; nothing was deleted ({CHECKED})")
}

fn counted(out: &[Gone]) -> (String, String) {
    let mut by: BTreeMap<&str, usize> = BTreeMap::new();
    for g in out {
        *by.entry(g.kind).or_default() += 1;
    }
    let what: Vec<String> = [
        ("database", "database", "databases"),
        ("prev", "previous save", "previous saves"),
        ("crash", "crash copy", "crash copies"),
        ("damaged", "damaged save", "damaged saves"),
        ("replaced", "replaced database", "replaced databases"),
        ("folder", "empty folder", "empty folders"),
        ("c", "C kept for an older save", "C kept for older saves"),
        (
            "index",
            "index kept for an older save",
            "indexes kept for older saves",
        ),
        (
            "diff",
            "matches kept for an older save",
            "matches kept for older saves",
        ),
        (
            "export",
            "BinExport file kept for an older save",
            "BinExport files kept for older saves",
        ),
        (
            "check",
            "copy of a stopped check",
            "copies of stopped checks",
        ),
        (
            "fresh",
            "analysis of a stopped export",
            "analyses of stopped exports",
        ),
    ]
    .into_iter()
    .filter_map(|(k, one, many)| {
        by.get(k)
            .map(|&n| format!("{n} {}", if n == 1 { one } else { many }))
    })
    .collect();
    let size = size_text(out.iter().map(|g| g.size).sum());
    (size, what.join(", "))
}

/// What more the flags not given would delete.
fn more(What { gone, unused, .. }: What, out: &[Gone]) -> Option<String> {
    let live = nexus::instances();
    let is_open = |idb: &Path| opened(&live, idb);
    let deleted: Vec<&Path> = out
        .iter()
        .filter(|g| g.kind == "database")
        .map(|g| g.path.as_path())
        .collect();
    let left: Vec<PathBuf> = store::all()
        .into_iter()
        .filter(|i| !deleted.contains(&i.as_path()) && !is_open(i))
        .collect();
    let mut tips = Vec::new();
    if !gone {
        let g: Vec<&PathBuf> = left
            .iter()
            .filter(|i| store::input_of(i).is_some_and(|x| x.gone))
            .collect();
        if !g.is_empty() {
            let size = size_text(g.iter().map(|i| store::own_bytes(i)).sum());
            tips.push(if g.len() == 1 {
                format!("--gone deletes the database whose input is gone ({size})")
            } else {
                format!(
                    "--gone deletes the {} databases whose input is gone ({size})",
                    g.len()
                )
            });
        }
    }
    if unused.is_none()
        && let Some(oldest) = left.iter().map(|i| days_since(store::last_used(i))).max()
        && oldest > 0
    {
        tips.push(format!(
            "--unused DAYS deletes the databases no command used for DAYS days (the oldest: {oldest} days)"
        ));
    }
    (!tips.is_empty()).then(|| tips.join("; "))
}
