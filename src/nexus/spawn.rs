//! A headless worker started.

use std::fs;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value as Json;

use super::lease::random_suffix;
use super::{Claim, Instance, PROTOCOL, VERSION, idb_key, log_dir, state_dir};
use crate::error::{Error, Result};

fn absolute(p: &Path) -> PathBuf {
    std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf())
}

/// `ida-nexus`, to start in a folder of its own: IDA's Python refuses one
/// with a sitecustomize.py, which someone else's may bring. What the
/// caller's environment says from the caller's folder stays true.
pub fn elsewhere(nexus: &Path) -> Command {
    let on_path = nexus.components().count() == 1;
    let mut cmd = Command::new(if on_path {
        nexus.to_path_buf()
    } else {
        absolute(nexus)
    });
    cmd.current_dir("/");
    for name in ["PATH", "PYTHONPATH", "IDAUSR", "IDADIR"] {
        let Some(all) = std::env::var_os(name).filter(|v| !v.is_empty()) else {
            continue;
        };
        let paths = std::env::split_paths(&all).map(|p| absolute(&p));
        if let Ok(all) = std::env::join_paths(paths) {
            cmd.env(name, all);
        }
    }
    cmd
}

/// Start `ida-nexus worker` on `input` (a binary, or an `.i64`) and wait
/// until it answers: as long as it works at it (a swapping machine takes
/// minutes), until it has done nothing for `wait`. The caller has the
/// claim on `idb`, and found no process on it since. `switches`: IDA's
/// command-line switches (`-T…`).
pub fn spawn(
    _claim: &Claim,
    nexus: &Path,
    input: &Path,
    idb: &Path,
    switches: &[String],
    wait: Duration,
    quiet: bool,
) -> Result<Instance> {
    let suffix = random_suffix()?;
    let mut cmd = elsewhere(nexus);
    cmd.env("IDA_NEXUS_STATE_DIR", absolute(&state_dir()));
    cmd.arg("worker").arg(input).args([
        "--managed",
        "--record-suffix",
        &suffix,
        "--lease-grace",
        "20",
        "--auto-analysis",
    ]);
    if !switches.is_empty() {
        cmd.arg("--").args(switches);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: setsid is async-signal-safe; the worker outlives rda and must
    // not get the terminal's Ctrl-C.
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let mut child = cmd.spawn().map_err(|e| {
        Error::NoIda(format!(
            "cannot run {}: {e} (install ida-nexus {VERSION}, or say where it is: `rda cfg set nexus.cmd PATH`)",
            nexus.display()
        ))
    })?;
    let log = log_dir().join(format!("{suffix}.log"));
    let t0 = Instant::now();
    let records = state_dir().join("instances");
    let pid = child.id();
    // not ready, it serves no one, and nothing is saved in it yet
    let stop = |child: &mut std::process::Child| {
        let _ = child.kill();
        let _ = child.wait();
    };
    let key = idb_key(idb);
    let mut moving = crate::worker::Moving::new(pid);
    let mut told = false;
    loop {
        if let Ok(rd) = fs::read_dir(&records) {
            for e in rd.flatten() {
                let p = e.path();
                let name = p
                    .file_name()
                    .map_or_default(|n| n.to_string_lossy().into_owned());
                if !name.ends_with(&format!("-{suffix}.json")) {
                    continue;
                }
                let Some(v) = fs::read_to_string(&p)
                    .ok()
                    .and_then(|t| serde_json::from_str::<Json>(&t).ok())
                else {
                    continue;
                };
                let version = v.get("version").and_then(Json::as_u64).unwrap_or(0);
                if version != PROTOCOL {
                    return Err(Error::NoIda(format!(
                        "{} speaks ida-nexus protocol {version}, not {PROTOCOL}: install ida-nexus {VERSION} (`rda doctor` checks it); the worker it started exits when idle",
                        nexus.display()
                    )));
                }
                let Some(i) = Instance::from_record(&v) else {
                    continue;
                };
                if i.started_as(pid, &key) && i.healthy() {
                    return Ok(i);
                }
            }
        }
        if let Ok(Some(st)) = child.try_wait() {
            let text = fs::read(&log).unwrap_or_default();
            let text = String::from_utf8_lossy(&text);
            if let Some(how) =
                crate::idacheck::not_set_up(&text, std::env::var_os("IDADIR").as_deref())
            {
                return Err(Error::NoIda(how));
            }
            let why = crate::idacheck::refusal(&text)
                .map_or_else(String::new, |w| format!(": IDA says {w:?}"));
            return Err(Error::Ida(format!(
                "ida-nexus worker exited ({st}) before it was ready{why}; its log: {}",
                log.display()
            )));
        }
        if crate::interrupt::requested() {
            stop(&mut child);
            return Err(Error::Interrupted);
        }
        if moving.still() >= wait {
            stop(&mut child);
            return Err(Error::NotReady(format!(
                "the IDA process for {} (pid {pid}) was not ready after {}, and had done nothing for the last {} (`timeout.launch`): stopped; its log: {}",
                input.display(),
                crate::worker::span(t0.elapsed().as_secs_f64()),
                crate::worker::span(wait.as_secs_f64()),
                log.display()
            )));
        }
        if !told && t0.elapsed() >= SLOW {
            told = true;
            crate::say::note(
                quiet,
                &format!(
                    "IDA (pid {pid}) is still starting after {}: it works at it, so rda waits",
                    crate::worker::span(SLOW.as_secs_f64())
                ),
            );
        }
        std::thread::sleep(Duration::from_millis(40));
    }
}

/// An IDA process still starting after this is said to be.
const SLOW: Duration = Duration::from_secs(30);

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Two workers with one suffix: each rda takes its own.
    #[test]
    fn a_started_worker_is_known_by_its_process_or_its_database() {
        let record = |pid: u32, key: &str| {
            Instance::from_record(&json!({
                "record_id": "1-abcdef", "pid": pid, "port": 1, "token": "t", "idb_key": key,
            }))
            .unwrap()
        };
        assert!(record(7, "mine").started_as(7, "mine"));
        assert!(record(8, "mine").started_as(7, "mine")); // through a wrapper
        assert!(!record(8, "another").started_as(7, "mine"));
    }
}
