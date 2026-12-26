//! Who may touch a database's files: nobody while IDA has it open or another
//! rda builds it.

use std::path::Path;
use std::time::SystemTime;

use crate::error::{Error, Result};
use crate::nexus;
use crate::store;

/// The claim to move or delete a database's files, refused while an IDA
/// process has it open or another rda is opening it.
pub fn free(idb: &Path) -> Result<nexus::Claim> {
    let Some(claim) = nexus::try_claim(idb)? else {
        return Err(Error::Usage(format!(
            "another rda is opening {}: try again once it has",
            idb.display()
        )));
    };
    if nexus::find(idb)?.is_some() {
        return Err(Error::Usage(format!(
            "{} is open in IDA: close it first",
            idb.display()
        )));
    }
    not_held(idb)?;
    Ok(claim)
}

/// The claim to delete a database that was looked into: [`free`], refused
/// also if another command has saved it since (`seen`: [`saved_at`] then).
pub fn still_free(idb: &Path, seen: Option<SystemTime>) -> Result<nexus::Claim> {
    let claim = free(idb)?;
    if saved_at(idb) != seen {
        return Err(Error::Usage(format!(
            "another command has saved {} since rda looked into it: try again",
            idb.display()
        )));
    }
    Ok(claim)
}

/// When a database was last saved.
#[must_use]
pub fn saved_at(idb: &Path) -> Option<SystemTime> {
    std::fs::metadata(idb).and_then(|m| m.modified()).ok()
}

/// Refuse to move or delete a database an IDA process rda can't reach has
/// open (a GUI, another tool's: its lock is on the unpacked files).
pub(super) fn not_held(idb: &Path) -> Result<()> {
    if store::held(idb) {
        return Err(Error::Usage(format!(
            "an IDA process that rda can't reach has {} open: close it there first",
            idb.display()
        )));
    }
    Ok(())
}

/// An exclusive lock on building a database: its file goes with it.
pub(super) struct BuildLock {
    _file: std::fs::File,
    path: std::path::PathBuf,
}

impl Drop for BuildLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path); // before the lock is released
    }
}

/// An exclusive lock on building `idb`, held while the guard lives.
pub(super) fn build_lock(idb: &Path) -> Result<BuildLock> {
    let path = idb.with_extension("i64.building");
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(|e| Error::Other(format!("{}: {e}", path.display())))?;
    // released when `f` drops
    match f.try_lock() {
        Ok(()) => {
            // what tells a killed build's file (`Db::unbuilt`)
            std::fs::write(&path, "unfinished\n")
                .map_err(|e| Error::Other(format!("{}: {e}", path.display())))?;
            Ok(BuildLock { _file: f, path })
        }
        Err(std::fs::TryLockError::WouldBlock) => Err(Error::Usage(format!(
            "{} is being built by another rda (a cache's first build takes minutes): wait for it",
            idb.display()
        ))),
        Err(std::fs::TryLockError::Error(e)) => {
            Err(Error::Other(format!("{}: {e}", path.display())))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_lock_is_exclusive_and_leaves_no_file() {
        let dir = tempfile::tempdir().unwrap();
        let idb = dir.path().join("kc.km.AGXG15C.i64");
        let marker = idb.with_extension("i64.building");
        let lock = build_lock(&idb).unwrap();
        assert_eq!(std::fs::read(&marker).unwrap(), b"unfinished\n");
        assert!(build_lock(&idb).is_err(), "a second build waits its turn");
        drop(lock);
        assert!(!marker.exists(), "the lock's file goes with the build");
        drop(build_lock(&idb).unwrap());
    }
}
