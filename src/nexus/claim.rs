//! The lock ida-nexus takes for a database it starts IDA on.

use std::fs::{self, File};
use std::path::Path;
use std::time::{Duration, Instant};

use super::{idb_key, state_dir};
use crate::error::{Error, Result};

/// One rda's right to start an IDA process on a database, and to move or
/// delete its files. IDA makes the files before it locks them, and serves
/// no one until it has read them: for seconds nothing else tells that they
/// are in use. It ends with the value.
pub struct Claim {
    _file: File,
}

/// The claim on `idb`; None: another rda has it.
pub fn try_claim(idb: &Path) -> Result<Option<Claim>> {
    let dir = state_dir().join("spawn");
    fs::create_dir_all(&dir).map_err(|e| Error::Ida(format!("create {}: {e}", dir.display())))?;
    let path = dir.join(format!("{}.lock", idb_key(idb)));
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(|e| Error::Ida(format!("open {}: {e}", path.display())))?;
    match file.try_lock() {
        Ok(()) => Ok(Some(Claim { _file: file })),
        Err(fs::TryLockError::WouldBlock) => Ok(None),
        Err(fs::TryLockError::Error(e)) => Err(Error::Ida(format!("lock {}: {e}", path.display()))),
    }
}

/// The claim on `idb`, once the rda that has it is done: it is opening it.
pub fn claim(idb: &Path, quiet: bool) -> Result<Claim> {
    let t0 = Instant::now();
    let mut told = false;
    loop {
        if let Some(c) = try_claim(idb)? {
            return Ok(c);
        }
        if crate::interrupt::requested() {
            return Err(Error::Interrupted);
        }
        if !told && t0.elapsed() >= WAITING {
            told = true;
            crate::say::note(
                quiet,
                &format!("another rda is opening {}: waiting for it", idb.display()),
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Waiting for another rda is said after this.
const WAITING: Duration = Duration::from_secs(3);
