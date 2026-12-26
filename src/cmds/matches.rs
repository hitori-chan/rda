//! Two databases' functions matched, for `diff prog`, `diff addr` and
//! `export --for`: what tells each function from the others, read in each
//! database's IDA (`builds.py`), matched by `rda_common::matching`, and the
//! result kept on disk until either database changes.

use std::path::{Path, PathBuf};

use rda_common::matching::align::Run;
use rda_common::matching::evidence::Step;
use rda_common::matching::fingerprint::Program;
pub use rda_common::matching::pair::{Match, Pair, Side, round};
use serde_json::{Value as Json, json};

use super::Sessions;
use crate::app::App;
use crate::error::{Error, Result};
use crate::session;
use crate::store::{self, Db};

/// The matched instructions of every function, by address: where one is
/// there whichever function holds it.
pub struct Code(Vec<Run>);

impl Code {
    pub fn new(matches: &[Match]) -> Code {
        let sure = matches.iter().filter(|m| !m.weak());
        let mut runs: Vec<_> = sure.flat_map(|m| m.runs.iter().copied()).collect();
        runs.sort_unstable();
        Code(runs)
    }

    pub fn there(&self, ea: u64) -> Option<u64> {
        let i = self.0.partition_point(|r| r.0 <= ea).checked_sub(1)?;
        let (first, last, there) = self.0[i];
        (ea <= last).then(|| there + (ea - first))
    }
}

/// How an address went through a function's match: `slot`, a virtual
/// method by its place in a vtable.
pub fn how(m: &Match) -> &'static str {
    match m.step {
        Step::Slot => "slot",
        _ => "match",
    }
}

/// A directory of this run's, gone with it.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What tells a database's functions and names from another state's: its
/// save, while the database in memory is that save (or none is), else the
/// IDA process's own count of changes.
fn state(app: &App, sessions: &mut Sessions, db: &Db) -> Result<Json> {
    if crate::nexus::find(&db.idb)?.is_none() {
        return Ok(store::save_stamp(&db.idb).unwrap_or(Json::Null));
    }
    Ok(revision(app, sessions, db)?["state"].take())
}

/// An open database's `state`, and its `count` of changes.
fn revision(app: &App, sessions: &mut Sessions, db: &Db) -> Result<Json> {
    let mut r = sessions
        .get_db(app, db)?
        .call("revision", json!({}), None)?;
    Ok(r.value["data"].take())
}

/// `<cache>/rda/diff/<key>-<key>/`: the last result of this pair, in this
/// order; of some `images` alone, in a folder of its own.
fn folder(here: &Db, there: &Db, images: &[String]) -> PathBuf {
    let key = |db: &Db| crate::nexus::idb_key(&db.idb);
    let mut name = format!("{}-{}", key(here), key(there));
    if !images.is_empty() {
        name += &format!("-{}", crate::nexus::idb_key(Path::new(&images.join("\n"))));
    }
    crate::pkg::cache_dir().join("diff").join(name)
}

/// The images either database was opened for, as its segments name them:
/// what of two caches' databases is worth matching unasked (each holds
/// the kernel, or libraries, beside them). None: they hold no images.
pub fn opened(here: &Db, there: &Db) -> Vec<String> {
    let mut out: Vec<String> = [here, there]
        .into_iter()
        .flat_map(store::opened_images)
        .map(|i| crate::dsc::short(&i).to_string())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The functions of `here` matched with `there`'s (`images`: only those
/// images', of two caches' databases): what the last run on this pair
/// found while neither database changed, else found now.
pub fn pair(
    app: &App,
    sessions: &mut Sessions,
    here: &Db,
    there: &Db,
    images: &[String],
) -> Result<Pair> {
    let dir = folder(here, there, images);
    // what else a result rests on: the package (its passes, what it reads)
    // and the matcher
    let by = json!([crate::pkg::module(), rda_common::matching::ID, images]);
    let states = [state(app, sessions, here)?, state(app, sessions, there)?];
    if !states.iter().any(Json::is_null)
        && let Some(p) = read(&dir, &states, &by)
    {
        return Ok(p);
    }
    // a first open and the passes a new rda runs come before the reading
    for db in [here, there] {
        let s = sessions.get_db(app, db)?;
        s.call("places", json!({"targets": []}), Some(s.opts.open_timeout))?;
    }
    let before = [
        revision(app, sessions, here)?,
        revision(app, sessions, there)?,
    ];
    let run = Scratch(
        crate::pkg::cache_dir()
            .join("diff")
            .join(format!("run-{}", std::process::id())),
    );
    std::fs::create_dir_all(&run.0)
        .map_err(|e| Error::Other(format!("{}: {e}", run.0.display())))?;
    let [a, b] = [
        fingerprint(app, sessions, here, images, &run.0)?,
        fingerprint(app, sessions, there, images, &run.0)?,
    ];
    let p = Pair::new(&a, &b);
    let after = [
        revision(app, sessions, here)?,
        revision(app, sessions, there)?,
    ];
    // another command's change in between: what was read may be from before it
    let same = (0..2).all(|i| before[i]["count"] == after[i]["count"]);
    let states = after.map(|mut r| r["state"].take());
    if same && !states.iter().any(Json::is_null) {
        let meta = json!({"idb": here.idb, "stamp": states[0], "other": there.idb, "other_stamp": states[1], "by": by});
        write(&dir, &meta, &p);
    }
    Ok(p)
}

/// What tells the functions of `db` (of `images`, in a cache's) from each
/// other, through a file in `dir`.
fn fingerprint(
    app: &App,
    sessions: &mut Sessions,
    db: &Db,
    images: &[String],
    dir: &Path,
) -> Result<Program> {
    let s = sessions.get_db(app, db)?;
    let asked = json!({"images": images});
    let r = s.call("fingerprints", asked, Some(s.opts.open_timeout))?;
    let path = dir.join("fingerprint.json");
    let bad = |e: String| Error::Other(format!("{}: {e}", path.display()));
    let out = json!({"of": r.value["data"]["of"], "path": path});
    s.call("fingerprints_out", out, Some(s.opts.open_timeout))?;
    let text = std::fs::read(&path).map_err(|e| bad(e.to_string()))?;
    let v = serde_json::from_slice(&text).map_err(|e| bad(e.to_string()))?;
    let p = Program::read(&v).ok_or_else(|| bad("not a fingerprint".into()))?;
    if p.functions.is_empty() && !images.is_empty() {
        return Err(Error::Usage(format!(
            "{} has no function of {}: `rda -d {} info --fields images` lists its images",
            db.name(),
            images.join(" or "),
            session::shell_word(&db.idb.display().to_string())
        )));
    }
    Ok(p)
}

fn read(dir: &Path, states: &[Json; 2], by: &Json) -> Option<Pair> {
    let load = |name: &str| std::fs::read(dir.join(name)).ok();
    let meta: Json = serde_json::from_slice(&load("meta.json")?).ok()?;
    if meta["stamp"] != states[0] || meta["other_stamp"] != states[1] || meta["by"] != *by {
        return None;
    }
    serde_json::from_slice(&load(meta["part"].as_str()?)?).ok()
}

/// Keeps `p` for the next run on the pair. One that can't be kept is found
/// again.
fn write(dir: &Path, meta: &Json, p: &Pair) {
    // the record last, naming its part: two runs at once each write a whole one
    let part = format!("{}.json", std::process::id());
    let mut meta = meta.clone();
    meta["part"] = json!(part);
    let put = |name: &str, v: serde_json::Result<Vec<u8>>| -> std::io::Result<()> {
        let tmp = dir.join(format!("{name}.tmp-{}", std::process::id()));
        std::fs::write(&tmp, v?)?;
        std::fs::rename(&tmp, dir.join(name))
    };
    let old = std::fs::read_dir(dir)
        .map(|d| d.flatten().map(|e| e.path()).collect::<Vec<_>>())
        .unwrap_or_default();
    if std::fs::create_dir_all(dir).is_ok()
        && put(&part, serde_json::to_vec(p)).is_ok()
        && put("meta.json", serde_json::to_vec(&meta)).is_ok()
    {
        for f in old {
            if f.file_name()
                .is_some_and(|n| n != "meta.json" && n != part.as_str())
            {
                let _ = std::fs::remove_file(f);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pair_kept_and_read_back() {
        let program = |at: u64| {
            let v = json!({
                "program": "", "sha256": "", "base": "0xfffffe0000000000", "prefix": "",
                "functions": [{"at": at, "name": "a \"b\"", "symbols": ["_b"], "image": "com.apple.kernel",
                               "chunks": format!("{at:x}:2"), "size": 4, "code": "AQAAAAIAAwAAAAQA", "hash": "ff", "loose": "f0"}],
                "data": [], "pointers": "", "vtables": [], "imports": [["_printf"]],
            });
            Program::read(&v).unwrap()
        };
        let p = Pair::new(&program(0x1000), &program(0x2000));
        assert_eq!(p.matches.len(), 1);
        let code = Code::new(&p.matches);
        assert_eq!(
            code.there(0xffff_fe00_0000_1004),
            Some(0xffff_fe00_0000_2004)
        );
        assert_eq!(code.there(0xffff_fe00_0000_1008), None);
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path().join("key");
        let (states, by) = ([json!([1, 2, 3]), json!(["x", 4])], json!("rda"));
        let meta = json!({"stamp": states[0], "other_stamp": states[1], "by": by});
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("older.json"), "{}").unwrap();
        write(&dir, &meta, &p);
        let kept = std::fs::read_dir(&dir).unwrap().count();
        assert_eq!(kept, 2, "the older one goes");
        assert_eq!(read(&dir, &states, &by).unwrap(), p);
        // another state of either, or another rda: found again
        assert!(read(&dir, &[json!([1, 2, 4]), states[1].clone()], &by).is_none());
        assert!(read(&dir, &[states[0].clone(), json!(["x", 5])], &by).is_none());
        assert!(read(&dir, &states, &json!("newer")).is_none());
    }
}
