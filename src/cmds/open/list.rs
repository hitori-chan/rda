//! `rda ls` and `rda status`: the databases there are, and what is open.

use std::path::Path;

use serde_json::{Value as Json, json};

use crate::app::App;
use crate::cli::QueryOpts;
use crate::cmds::list_local;
use crate::error::{Error, Result};
use crate::store::{self, CacheKind};
use crate::{nexus, say};

pub fn ls(app: &App, all: bool, check: bool, q: &QueryOpts) -> Result<String> {
    let live = nexus::instances();
    let opts = app.opts()?;
    let mut rows = Vec::new();
    let mut listed = Vec::new();
    // its size, when it was last written, what rda set aside beside it,
    // whether IDA can open the save (`check`), and its IDA process
    let state = |r: &mut serde_json::Map<String, Json>, idb: &Path| {
        if let Ok(m) = std::fs::metadata(idb) {
            r.insert("idb".into(), json!(idb.display().to_string()));
            r.insert("size".into(), json!(m.len()));
            if let Ok(t) = m.modified() {
                r.insert("saved".into(), json!(crate::render::local_time(t)));
            }
            let prev = store::prev_bytes(idb);
            if prev > 0 {
                r.insert("prev".into(), json!(prev));
            }
            let aside = store::aside(idb).len();
            if aside > 0 {
                r.insert("aside".into(), json!(aside));
            }
            if let Some(input) = store::input_of(idb) {
                r.entry("path")
                    .or_insert_with(|| json!(input.path.display().to_string()));
                if input.gone {
                    r.insert("gone".into(), json!(true));
                }
            }
            match store::base_of(idb) {
                Some(CacheKind::Kernel) => drop(r.insert("kernel".into(), json!(true))),
                Some(CacheKind::Dyld) => drop(r.insert("header".into(), json!(true))),
                None => {}
            }
            if check {
                say::note(app.cli.quiet, &format!("checking {}", idb.display()));
                let c = crate::idacheck::check(idb, &opts.nexus, opts.spawn_wait);
                r.insert(
                    "check".into(),
                    json!(match c {
                        Ok(c) if c.ok() => "ok".to_string(),
                        Ok(c) => format!("damaged: {}", c.summary()),
                        Err(Error::Interrupted) => return Err(Error::Interrupted),
                        Err(e) => format!("not checked: {e}"),
                    }),
                );
            }
        }
        let key = nexus::idb_key(idb);
        if let Some(i) = live.iter().find(|i| i.idb_key == key) {
            r.insert("open".into(), json!(true));
            r.insert("pid".into(), json!(i.pid));
            if i.backend == "gui" {
                r.insert("gui".into(), json!(true));
            }
        }
        Ok(())
    };
    // paths as .rda.toml writes them: from its directory
    let home = app.ws.dir.as_deref();
    for (alias, e) in &app.ws.dbs {
        let mut r = serde_json::Map::new();
        r.insert("database".into(), json!(alias));
        let path = home
            .and_then(|h| e.path.strip_prefix(h).ok())
            .unwrap_or(&e.path);
        r.insert("path".into(), json!(path.display().to_string()));
        if let Some(a) = &e.arch {
            r.insert("arch".into(), json!(a));
        }
        if let Ok(db) = store::locate_entry(e) {
            let key = match db.cache.as_ref().map(|c| c.kind) {
                Some(CacheKind::Dyld) => "images",
                _ => "kexts",
            };
            if !e.images.is_empty() {
                r.insert(key.into(), json!(e.images));
            }
            state(&mut r, &db.idb)?;
            listed.push(db.idb);
        } else {
            r.insert("missing".into(), json!(true));
        }
        if app.ws.default.as_deref() == Some(alias.as_str()) {
            r.insert("default".into(), json!(true));
        }
        rows.push(Json::Object(r));
    }
    if all {
        // the store's other databases: other workspaces', kernels'
        for idb in store::all() {
            if !listed.contains(&idb) {
                let mut r = serde_json::Map::new();
                state(&mut r, &idb)?;
                rows.push(Json::Object(r));
            }
        }
    }
    if all && !app.cli.quiet {
        say::note_after(&store_summary(&rows));
    }
    if !all && rows.is_empty() && !app.cli.quiet {
        // `no results` alone reads as no database at all
        let others = store::all();
        if !others.is_empty() {
            let keys: Vec<String> = others.iter().map(|i| nexus::idb_key(i)).collect();
            let open = live.iter().filter(|i| keys.contains(&i.idb_key)).count();
            let here = if app.ws.dir.is_some() {
                "this workspace has no database"
            } else {
                "no workspace here (.rda.toml, in this directory or above)"
            };
            say::note_after(&format!(
                "{here}; rda's store has {} database{}{}: `rda ls --all` lists them",
                others.len(),
                if others.len() == 1 { "" } else { "s" },
                if open > 0 {
                    format!(", {open} open in IDA")
                } else {
                    String::new()
                }
            ));
        }
    }
    // a workspace's database is its alias: where IDA keeps it, with --all
    // or --fields idb
    let mut q = q.clone();
    if !all {
        q.fields.get_or_insert_with(|| "-idb".into());
    }
    list_local(app, rows, &q, false)
}

/// `ls --all`'s last line: the store's size, and what `rda prune` frees.
fn store_summary(rows: &[Json]) -> String {
    let n = |r: &Json, k: &str| r.get(k).and_then(Json::as_u64).unwrap_or(0);
    let dbs: Vec<&Json> = rows.iter().filter(|r| r.get("size").is_some()).collect();
    let total: u64 = dbs.iter().map(|r| n(r, "size") + n(r, "prev")).sum();
    let prev: u64 = dbs.iter().map(|r| n(r, "prev")).sum();
    let gone: Vec<&&Json> = dbs.iter().filter(|r| r.get("gone").is_some()).collect();
    let size = crate::render::size_text;
    let mut out = format!(
        "{} database{}, {}",
        dbs.len(),
        if dbs.len() == 1 { "" } else { "s" },
        size(total)
    );
    if prev > 0 {
        out += &format!(
            "; {} of it previous saves (`rda prune` deletes each once the save after it opens)",
            size(prev)
        );
    }
    if !gone.is_empty() {
        out += &format!(
            "; {} whose input is gone, {} (`rda prune --gone`)",
            gone.len(),
            size(gone.iter().map(|r| n(r, "size") + n(r, "prev")).sum())
        );
    }
    out
}

pub fn status(app: &App, q: &QueryOpts) -> Result<String> {
    let root = store::root();
    let mut rows = Vec::new();
    crate::worker::prune();
    let now = crate::worker::now();
    for i in nexus::instances() {
        let idb = Path::new(&i.idb_path);
        let alias = app.ws.dbs.iter().find(|(_, e)| {
            store::locate_entry(e).is_ok_and(|d| nexus::idb_key(&d.idb) == i.idb_key)
        });
        let ours = crate::worker::read(i.pid);
        let in_store = idb.starts_with(&root);
        if alias.is_none() && !in_store && ours.is_none() {
            continue; // another tool's database
        }
        // an .i64 rda opened where it is: the path -d takes
        let name = match alias {
            Some((a, _)) => a.clone(),
            None if in_store => store::name_of(idb),
            None => say::shell_word(&idb.trim_prefix(&app.cwd).display().to_string()),
        };
        let mut r = serde_json::Map::new();
        r.insert("database".into(), json!(name));
        r.insert("pid".into(), json!(i.pid));
        r.insert("port".into(), json!(i.port));
        r.insert("backend".into(), json!(i.backend));
        if i.managed {
            r.insert("managed".into(), json!(true));
        }
        let jobs: Vec<String> = crate::background::of(idb)
            .into_iter()
            .map(|j| {
                let what = match j.cmd.as_str() {
                    "recover" => "recovery passes".to_string(),
                    c => c.replace('_', " "),
                };
                if j.progress.is_empty() {
                    format!("{what} (pid {})", j.pid)
                } else {
                    format!("{what}: {} (pid {})", j.progress, j.pid)
                }
            })
            .collect();
        if !jobs.is_empty() {
            r.insert("building".into(), json!(jobs.join("; ")));
        }
        if let Some(w) = ours {
            let state = w.state(now);
            r.insert("state".into(), json!(state.word()));
            if let Some(t) = w.since() {
                r.insert("since".into(), json!(crate::render::local_time(epoch(t))));
            }
            if let Some(c) = &w.call {
                r.insert("running".into(), json!(c.line()));
                if let Some(p) = c.client {
                    r.insert("client".into(), json!(p));
                }
                if let Some(d) = &c.doing {
                    r.insert("doing".into(), json!(d));
                }
            }
            if state == crate::worker::State::Stuck
                && let Some(t) = w.stalled(now)
            {
                r.insert("stalled".into(), json!(crate::worker::span(t)));
            }
        }
        r.insert("idb".into(), json!(i.idb_path));
        rows.push(Json::Object(r));
    }
    list_local(app, rows, q, false)
}

/// Seconds since the epoch as a time.
fn epoch(t: f64) -> std::time::SystemTime {
    std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs_f64(t.max(0.0))
}
