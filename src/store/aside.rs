//! Databases put aside: what a crash left, what `--fresh` replaced, and the
//! save before the last.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::{Unsaved, is_idb, unsaved};
use crate::error::{Error, Result};

/// The unpacked files of a database IDA has open (`.id0` …).
pub(super) const UNPACKED: &[&str] = &["id0", "id1", "id2", "nam", "til"];

/// A live IDA holds `idb`'s unpacked `.id0` (an exclusive `flock` while it
/// has the database open).
#[must_use]
pub fn held(idb: &Path) -> bool {
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(idb.with_extension("id0"))
        .is_ok_and(|f| f.try_lock().is_err())
}

/// Move `files` into `<idb>.<why>-<secs>/`, which it makes: a folder that
/// is there holds an earlier copy, so the next second's name is taken.
fn aside_into(idb: &Path, why: &str, files: Vec<PathBuf>) -> Result<PathBuf> {
    let mut secs = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let dir = loop {
        let dir = idb.with_extension(format!("i64.{why}-{secs}"));
        match fs::create_dir(&dir) {
            Ok(()) => break dir,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => secs += 1,
            Err(e) => return Err(Error::Other(format!("create {}: {e}", dir.display()))),
        }
    };
    for p in files {
        fs::rename(&p, dir.join(p.file_name().unwrap_or_default()))
            .map_err(|e| Error::Other(format!("move {} aside: {e}", p.display())))?;
    }
    Ok(dir)
}

/// `idb`'s unpacked files that are there.
fn unpacked(idb: &Path) -> Vec<PathBuf> {
    UNPACKED
        .iter()
        .map(|ext| idb.with_extension(ext))
        .filter(|p| p.is_file())
        .collect()
}

/// Move `idb`'s unpacked files (no IDA holds them) into
/// `<idb>.<why>-<secs>/`: the next open reads the save. None: there were
/// none.
pub fn set_aside(idb: &Path, why: &str) -> Result<Option<PathBuf>> {
    let files = unpacked(idb);
    if files.is_empty() {
        return Ok(None);
    }
    aside_into(idb, why, files).map(Some)
}

/// Move the database itself aside (`.i64` and unpacked files) into
/// `<idb>.<why>-<secs>/` (`replaced`: by `open --fresh`).
pub fn move_aside(idb: &Path, why: &str) -> Result<PathBuf> {
    let mut files = unpacked(idb);
    files.extend(idb.is_file().then(|| idb.to_path_buf()));
    aside_into(idb, why, files)
}

/// Put what [`move_aside`] moved into `dir` back: the database that was to
/// replace it could not be made. False: something is in its place.
pub fn put_back(idb: &Path, dir: &Path) -> bool {
    if idb.exists() || held(idb) {
        return false;
    }
    for p in unpacked(idb) {
        let _ = fs::remove_file(p); // the failed one's
    }
    let Some(home) = idb.parent() else {
        return false;
    };
    let back = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .all(|e| fs::rename(e.path(), home.join(e.file_name())).is_ok());
    let _ = fs::remove_dir(dir);
    back && idb.is_file()
}

/// Delete what an open that began at `since` and failed unpacked beside
/// `idb` (no IDA holds it): IDA's reading of the save, which stays. Files
/// older than it are another's (IDA closed them unpacked), and stay.
pub fn drop_unpacked(idb: &Path, since: SystemTime) {
    if held(idb) {
        return;
    }
    // a file's time is the kernel's clock tick, a little behind
    let since = since - Duration::from_millis(20);
    for p in unpacked(idb) {
        if fs::metadata(&p)
            .and_then(|m| m.modified())
            .is_ok_and(|t| t >= since)
        {
            let _ = fs::remove_file(p);
        }
    }
}

/// Move `idb`'s save alone (not the unpacked files a live IDA may be
/// using) into `<idb>.<why>-<secs>/`.
pub fn save_aside(idb: &Path, why: &str) -> Result<PathBuf> {
    aside_into(idb, why, vec![idb.to_path_buf()])
}

/// Why rda set a copy aside, as its name says: `x.i64.crash-<secs>`.
pub const ASIDE: [&str; 3] = ["crash", "damaged", "replaced"];

/// A file or folder of some database in a store folder: a save (one
/// before it too), what IDA unpacked, or what rda set aside.
pub(super) fn of_a_database(p: &Path) -> bool {
    let name = p
        .file_name()
        .map_or_default(|n| n.to_string_lossy().into_owned());
    is_idb(p)
        || name.ends_with(".i64.prev")
        || ASIDE.iter().any(|w| name.contains(&format!(".i64.{w}-")))
        || p.extension()
            .is_some_and(|x| UNPACKED.iter().any(|u| x.eq_ignore_ascii_case(u)))
}

/// What rda set aside beside `idb`: crashed processes' unsaved state
/// (`.crash-…`), databases `open --fresh` replaced (`.replaced-…`), saves
/// IDA could not open that the previous one replaced (`.damaged-…`).
#[must_use]
pub fn aside(idb: &Path) -> Vec<PathBuf> {
    let Some(name) = idb.file_name().map(|n| n.to_string_lossy().into_owned()) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = idb
        .parent()
        .and_then(|d| fs::read_dir(d).ok())
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name().is_some_and(|n| {
                let n = n.to_string_lossy();
                ASIDE.iter().any(|w| n.starts_with(&format!("{name}.{w}-")))
            })
        })
        .collect();
    out.sort();
    out
}

/// The save before `idb`'s last one, while it may be needed: `<idb>.prev`.
#[must_use]
pub fn prev(idb: &Path) -> PathBuf {
    idb.with_extension("i64.prev")
}

/// Keep `idb`'s save as [`prev`] before IDA writes a new one: a link (IDA
/// writes each save to a new file, so the link keeps this one), else a
/// copy. None: there is no save, or it could not be kept.
pub fn keep_prev(idb: &Path) -> Option<PathBuf> {
    if !idb.is_file() {
        return None;
    }
    let p = prev(idb);
    let _ = fs::remove_file(&p);
    if fs::hard_link(idb, &p).is_ok() || fs::copy(idb, &p).is_ok() {
        return Some(p);
    }
    let _ = fs::remove_file(&p); // a part of it is no save
    None
}

/// An IDA process that died on `idb` without saving leaves its unpacked
/// files, marked open (the B-tree's `isTreeOpen` byte, as ida-nexus reads
/// it). Moved aside into `<idb>.crash-<secs>/`, so IDA reopens the last
/// save and the unsaved state is kept; the directory. With no save, what is
/// there goes, marked or not: IDA takes it for a database it can't read,
/// and refuses to make one. None: nothing died there, or IDA has it open.
///
/// `left`: the changes the process listed. With none that the save lacks,
/// the unpacked files hold nothing, and are deleted; with some, they are
/// kept, marked or not (IDA writes the mark some time after it opens), the
/// list with them.
pub fn crashed_aside(idb: &Path, left: Option<&Unsaved>) -> Result<Option<PathBuf>> {
    if held(idb) {
        return Ok(None);
    }
    if left.is_some_and(|u| u.any(idb)) {
        let mut files = unpacked(idb);
        files.push(unsaved::path(idb));
        return aside_into(idb, "crash", files).map(Some);
    }
    unsaved::forget(idb);
    if !idb.is_file() {
        return set_aside(idb, "crash");
    }
    if left.is_some() {
        for p in unpacked(idb) {
            let _ = fs::remove_file(p);
        }
        return Ok(None);
    }
    let id0 = idb.with_extension("id0");
    let mut head = [0u8; 28];
    let open_marked = fs::File::open(&id0).is_ok_and(|mut f| {
        f.read_exact(&mut head).is_ok() && &head[19..28] == b"B-tree v2" && head[18] == 1
    });
    if !open_marked {
        return Ok(None);
    }
    set_aside(idb, "crash")
}

/// The bytes of `idb`'s previous save when it is a file of its own (not
/// a second name of the save).
#[must_use]
pub fn prev_bytes(idb: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    let save = fs::metadata(idb).ok().map(|m| (m.dev(), m.ino()));
    fs::metadata(prev(idb))
        .ok()
        .filter(|m| m.is_file() && Some((m.dev(), m.ino())) != save)
        .map_or(0, |m| m.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_set_aside_replaces_nothing_set_aside_before() {
        let dir = tempfile::tempdir().unwrap();
        let idb = dir.path().join("a.i64");
        // three in one second, or nearly
        for n in ["one", "two", "three"] {
            fs::write(&idb, n).unwrap();
            move_aside(&idb, "replaced").unwrap();
        }
        let kept: Vec<String> = aside(&idb)
            .iter()
            .map(|d| fs::read_to_string(d.join("a.i64")).unwrap())
            .collect();
        assert_eq!(kept, ["one", "two", "three"]);
    }
}
