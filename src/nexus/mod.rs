//! ida-nexus, protocol 11: finding the IDA process that holds a database, and
//! its record. How rda talks to one is in the parts: a lease (`lease`), what
//! it asks (`run`), over HTTP (`wire`), and one started (`spawn`).

mod claim;
mod lease;
mod run;
mod spawn;
mod wire;

use std::fs::{self, File};
use std::path::{Path, PathBuf};

use serde_json::Value as Json;
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::pkg;

pub use claim::{Claim, claim, try_claim};
pub use lease::{Lease, operation_id};
pub use run::{Executed, cancel, execute, save, shutdown, wait_analysis};
pub use spawn::{elsewhere, spawn};
pub use wire::Reply;

/// The protocol rda speaks.
pub const PROTOCOL: u64 = 11;

/// The ida-nexus release that speaks it, for messages.
pub const VERSION: &str = "0.15.0";

/// `$IDA_NEXUS_STATE_DIR`, else the first `$IDAUSR` entry + `/nexus`, else
/// `~/.idapro/nexus`: where ida-nexus keeps its instance records.
#[must_use]
pub fn state_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("IDA_NEXUS_STATE_DIR").filter(|d| !d.is_empty()) {
        return PathBuf::from(d);
    }
    if let Ok(u) = std::env::var("IDAUSR")
        && let Some(first) = u.split(':').next().filter(|s| !s.is_empty())
    {
        return PathBuf::from(first).join("nexus");
    }
    pkg::home().join(".idapro/nexus")
}

/// Where ida-nexus writes each worker's log.
#[must_use]
pub fn log_dir() -> PathBuf {
    state_dir().join("logs")
}

/// ida-nexus's key for a database: the first 16 hex digits of the SHA-256
/// of its canonical path. A new one's file is not there yet: its folder's
/// links are followed all the same, or the key would change once it is.
#[must_use]
pub fn idb_key(path: &Path) -> String {
    let canon = path
        .ancestors()
        .find_map(|dir| {
            let real = fs::canonicalize(dir).ok()?;
            let rest = path.strip_prefix(dir).ok()?;
            // joined with nothing, a file's path would end in a slash
            Some(if rest.as_os_str().is_empty() {
                real
            } else {
                real.join(rest)
            })
        })
        .unwrap_or_else(|| path.to_path_buf());
    let d = Sha256::digest(canon.to_string_lossy().as_bytes());
    crate::hex::encode(&d[..8])
}

/// One live IDA process, as its instance record describes it.
#[derive(Debug, Clone)]
pub struct Instance {
    pub record_id: String,
    /// `gui` or `idalib`.
    pub backend: String,
    pub pid: u32,
    pub port: u16,
    token: String,
    pub idb_path: String,
    pub idb_key: String,
    /// A managed worker exits when its last lease goes.
    pub managed: bool,
}

impl Instance {
    /// A record for a test: `pid`'s, with the id `record_id`.
    #[cfg(test)]
    #[must_use]
    pub fn for_test(pid: u32, record_id: &str) -> Self {
        Self {
            record_id: record_id.into(),
            backend: "idalib".into(),
            pid,
            port: 0,
            token: String::new(),
            idb_path: String::new(),
            idb_key: String::new(),
            managed: true,
        }
    }

    fn from_record(v: &Json) -> Option<Self> {
        let s = |k: &str| v.get(k).and_then(Json::as_str).map(str::to_string);
        Some(Self {
            record_id: s("record_id")?,
            backend: s("backend").unwrap_or_default(),
            pid: u32::try_from(v.get("pid")?.as_u64()?).ok()?,
            port: u16::try_from(v.get("port")?.as_u64()?).ok()?,
            token: s("token")?,
            idb_path: s("idb_path").unwrap_or_default(),
            idb_key: s("idb_key").unwrap_or_default(),
            managed: v.get("managed").and_then(Json::as_bool).unwrap_or(false),
        })
    }

    /// The worker started as `pid` for the database `key`: its record's
    /// process, or (`nexus.cmd` a wrapper, with a pid of its own) its
    /// record's database. A record's name alone could be another's.
    fn started_as(&self, pid: u32, key: &str) -> bool {
        self.pid == pid || self.idb_key == key
    }
}

/// `path`'s owner holds an exclusive `flock` on it. Probed with a shared
/// lock, so that two rda probing a gone process's record at once don't take
/// each other for its owner. Never creates the file.
fn lock_held(path: &Path) -> bool {
    File::open(path).is_ok_and(|f| f.try_lock_shared().is_err())
}

/// A record's process is alive: it holds the record's lock (`lock`), and
/// its pid is a process (ida-nexus probing the lock holds it for a moment).
fn alive(v: &Json, lock: &Path) -> bool {
    lock_held(lock)
        && v.get("pid")
            .and_then(Json::as_u64)
            .is_none_or(|pid| Path::new(&format!("/proc/{pid}")).exists())
}

/// Every live instance of rda's protocol (stale records, whose owner is
/// gone, are skipped; ida-nexus reaps them).
#[must_use]
pub fn instances() -> Vec<Instance> {
    let dir = state_dir().join("instances");
    let Ok(rd) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for e in rd.flatten() {
        let p = e.path();
        if p.extension().is_none_or(|x| x != "json") {
            continue;
        }
        let Ok(text) = fs::read_to_string(&p) else {
            continue;
        };
        let Ok(v) = serde_json::from_str::<Json>(&text) else {
            continue;
        };
        if v.get("version").and_then(Json::as_u64) != Some(PROTOCOL) {
            continue;
        }
        if !alive(&v, &p.with_extension("lock")) {
            continue;
        }
        if let Some(i) = Instance::from_record(&v) {
            out.push(i);
        }
    }
    out.sort_by(|a, b| a.record_id.cmp(&b.record_id));
    out
}

/// Instances of other protocol versions that are alive (holding `key`'s
/// database; None: any): rda can't talk to them, and says so instead of
/// starting a second IDA.
#[must_use]
pub fn foreign_versions(key: Option<&str>) -> Vec<u64> {
    let dir = state_dir().join("instances");
    let Ok(rd) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for e in rd.flatten() {
        let p = e.path();
        let Some(v) = fs::read_to_string(&p)
            .ok()
            .and_then(|t| serde_json::from_str::<Json>(&t).ok())
        else {
            continue;
        };
        let version = v.get("version").and_then(Json::as_u64).unwrap_or(0);
        if version != PROTOCOL
            && key.is_none_or(|k| v.get("idb_key").and_then(Json::as_str) == Some(k))
            && alive(&v, &p.with_extension("lock"))
        {
            out.push(version);
        }
    }
    out
}

/// The live instance holding the database `idb`, if any.
pub fn find(idb: &Path) -> Result<Option<Instance>> {
    let key = idb_key(idb);
    let owners: Vec<Instance> = instances()
        .into_iter()
        .filter(|i| i.idb_key == key)
        .collect();
    if owners.len() > 1 {
        let ids: Vec<&str> = owners.iter().map(|i| i.record_id.as_str()).collect();
        return Err(Error::Ida(format!(
            "{} is held by {} IDA processes ({}); close all but one",
            idb.display(),
            owners.len(),
            ids.join(", ")
        )));
    }
    if owners.is_empty()
        && let Some(v) = foreign_versions(Some(&key)).first()
    {
        return Err(Error::Ida(format!(
            "{} is open in an IDA that speaks ida-nexus protocol {v}, not {PROTOCOL}: \
             a GUI has to be closed; a headless one exits by itself once idle",
            idb.display()
        )));
    }
    Ok(owners.into_iter().next())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_gone_process_record_is_not_alive() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("1-ab.lock");
        File::create(&lock).unwrap();
        let rec = json!({"pid": std::process::id()});
        assert!(!alive(&rec, &lock));
        // another rda probing it at the same time
        let probe = File::open(&lock).unwrap();
        probe.lock_shared().unwrap();
        assert!(!alive(&rec, &lock));
        drop(probe);
        // its owner holds it
        let owner = File::open(&lock).unwrap();
        owner.lock().unwrap();
        assert!(alive(&rec, &lock));
        // ida-nexus probing the record of a process gone
        let mut c = std::process::Command::new("true").spawn().unwrap();
        let gone = c.id();
        c.wait().unwrap();
        assert!(!alive(&json!({"pid": gone}), &lock));
        assert!(!alive(&rec, &dir.path().join("none.lock")));
    }
}
