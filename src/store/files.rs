//! A database's files: their size, when it was last used, and their removal.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use super::aside::{UNPACKED, of_a_database};
use super::index::{forget_folder, update_index};
use super::{base_of, is_idb, root};
use crate::error::{Error, Result};

/// Bytes in a file or a directory tree.
#[must_use]
pub fn size_of(p: &Path) -> u64 {
    match fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() => {
            fs::read_dir(p).map_or(0, |rd| rd.flatten().map(|e| size_of(&e.path())).sum())
        }
        Ok(m) => m.len(),
        Err(_) => 0,
    }
}

/// Delete a database rda made: its `.i64`, what IDA unpacked or left beside
/// it after a crash, and its directory once no database is left in it (the
/// copy of the binary goes with it). A kernelcache's kexts' database keeps
/// the kernel's beside it. Returns the bytes freed.
pub fn remove_idb(idb: &Path) -> Result<u64> {
    let root = root();
    let dir = idb.parent().unwrap_or(Path::new("/"));
    if dir.parent() != Some(root.as_path()) {
        return Err(Error::Usage(format!(
            "{} is not in rda's store ({}): rda deletes only the databases it made",
            idb.display(),
            root.display()
        )));
    }
    let mut freed = 0;
    for p in own_files(idb) {
        freed += size_of(&p);
        let r = if p.is_dir() {
            fs::remove_dir_all(&p)
        } else {
            fs::remove_file(&p)
        };
        r.map_err(|err| Error::Other(format!("{}: {err}", p.display())))?;
    }
    // another database's: one being analysed for the first time too, or set aside
    let left = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .any(|e| of_a_database(&e.path()));
    if left {
        update_index(|index| index.exports.remove(&idb.display().to_string()).is_some());
    } else {
        freed += size_of(dir);
        fs::remove_dir_all(dir).map_err(|e| Error::Other(format!("{}: {e}", dir.display())))?;
        forget_folder(dir);
    }
    Ok(freed)
}

/// A line in `deleted.jsonl`, beside the databases' folder: what rda
/// deleted that can't be built again without IDA, when, by which command,
/// and the input it was of. A log that can't be written stops nothing.
pub fn log_deleted(kind: &str, path: &Path, input: Option<&Path>, size: u64, why: &str) {
    use std::io::Write;
    let line = serde_json::json!({
        "time": crate::render::local_time(SystemTime::now()),
        "command": crate::session::origin(),
        "kind": kind,
        "path": path,
        "size": size,
        "input": input,
        "why": why,
    });
    if let Some(dir) = root().parent()
        && let Ok(mut f) = fs::File::options()
            .create(true)
            .append(true)
            .open(dir.join("deleted.jsonl"))
    {
        let _ = f.write_all(format!("{line}\n").as_bytes()); // one write: two commands' lines don't mix
    }
}

/// A database's own files in its folder: the `.i64`, what IDA unpacked
/// beside it, its previous save and the copies set aside.
fn own_files(idb: &Path) -> Vec<PathBuf> {
    let stem = idb
        .file_name()
        .map_or_default(|n| n.to_string_lossy().trim_end_matches(".i64").to_string());
    let Some(dir) = idb.parent() else {
        return Vec::new();
    };
    fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name == format!("{stem}.i64")
                || name.starts_with(&format!("{stem}.i64."))
                || UNPACKED.iter().any(|x| name == format!("{stem}.{x}"))
        })
        .map(|e| e.path())
        .collect()
}

/// The bytes [`remove_idb`] frees, its folder's other files aside.
#[must_use]
pub fn own_bytes(idb: &Path) -> u64 {
    own_files(idb).iter().map(|p| size_of(p)).sum()
}

/// The long builds `persist.py` keeps past an IDA process (its `KINDS`):
/// the folder, the kind `rda prune` lists it as, what it is.
pub const KEPT: [(&str, &str, &str); 4] = [
    ("ctext", "c", "the C"),
    ("operands", "index", "the operands' index"),
    ("text", "index", "the instructions' text"),
    ("accesses", "index", "the functions' memory accesses"),
];

/// What tells one save of `idb` from another, as `persist.stamp` has it:
/// size, modification time (ns), inode (IDA writes each to a new file).
#[must_use]
pub fn save_stamp(idb: &Path) -> Option<serde_json::Value> {
    use std::os::unix::fs::MetadataExt;
    let md = fs::metadata(idb).ok()?;
    let ns = u64::try_from(md.mtime()).unwrap_or(0) * 1_000_000_000
        + u64::try_from(md.mtime_nsec()).unwrap_or(0);
    Some(serde_json::json!([md.size(), ns, md.ino()]))
}

/// The file whose time says when a command last used `idb`.
fn use_mark(idb: &Path) -> PathBuf {
    let mut p = idb.as_os_str().to_owned();
    p.push(".used");
    p.into()
}

/// A command uses `idb`, a database of the store: its mark is written
/// again once it is an hour old. A mark that can't be written stops
/// nothing: the last save counts.
pub fn mark_used(idb: &Path) {
    const FRESH: Duration = Duration::from_secs(3600);
    if idb.parent().and_then(Path::parent) != Some(root().as_path()) {
        return;
    }
    let mark = use_mark(idb);
    if modified(&mark).is_some_and(|t| t.elapsed().is_ok_and(|d| d < FRESH)) {
        return;
    }
    if let Ok(f) = fs::File::create(&mark) {
        let _ = f.set_modified(SystemTime::now());
    }
}

fn modified(p: &Path) -> Option<SystemTime> {
    fs::metadata(p).and_then(|m| m.modified()).ok()
}

/// When a command last used `idb`: its mark ([`mark_used`]) or its last
/// save, the later. A cache's base database counts the use of the
/// databases made from it, beside it.
#[must_use]
pub fn last_used(idb: &Path) -> Option<SystemTime> {
    let used = |idb: &Path| modified(idb).max(modified(&use_mark(idb)));
    let own = used(idb);
    if base_of(idb).is_none() {
        return own;
    }
    idb.parent()
        .and_then(|d| fs::read_dir(d).ok())
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| is_idb(&e.path()))
        .filter_map(|e| used(&e.path()))
        .chain(own)
        .max()
}

/// Store folders with nothing of a database's in them, untouched
/// for `age`: what a first open that failed left.
#[must_use]
pub fn empty_folders(age: Duration) -> Vec<PathBuf> {
    let now = SystemTime::now();
    let old = |m: &fs::Metadata| {
        m.modified()
            .ok()
            .and_then(|t| now.duration_since(t).ok())
            .is_some_and(|d| d >= age)
    };
    let mut out = Vec::new();
    for e in fs::read_dir(root()).into_iter().flatten().flatten() {
        let dir = e.path();
        if !e.metadata().is_ok_and(|m| m.is_dir() && old(&m)) {
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        let busy = rd
            .flatten()
            .any(|f| of_a_database(&f.path()) || !f.metadata().is_ok_and(|m| old(&m)));
        if !busy {
            out.push(dir);
        }
    }
    out.sort();
    out
}

/// Delete a store folder with no database in it; the bytes freed.
pub fn remove_folder(dir: &Path) -> Result<u64> {
    if dir.parent() != Some(root().as_path()) {
        return Err(Error::Usage(format!(
            "{} is not in rda's store ({})",
            dir.display(),
            root().display()
        )));
    }
    let freed = size_of(dir);
    fs::remove_dir_all(dir).map_err(|e| Error::Other(format!("{}: {e}", dir.display())))?;
    forget_folder(dir);
    Ok(freed)
}
