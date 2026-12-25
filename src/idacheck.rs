//! Whether IDA can open a database as saved: the `.i64` alone (none of the
//! unpacked files beside it), under a second name in a folder of its own,
//! opened by idalib in a child process, with IDA's log. A database IDA
//! cannot open says only "Failed to open database" through ida-nexus; the
//! log says why ("Database is empty", error 4). A live IDA can be serving a
//! database from memory while the save on disk is already unreadable: this
//! reads the save.

use std::ffi::OsStr;
use std::io::Read;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::error::{Error, Result};

/// What IDA made of a saved database.
#[derive(Debug, Clone)]
pub struct Check {
    /// `open_database`'s return code: 0 opened.
    pub rc: i64,
    /// Functions it has, when it opened.
    pub functions: Option<u64>,
    /// IDA's last log lines, when it did not.
    pub log: Vec<String>,
    /// It opened without its root node (its input file, processor and
    /// hashes), twice: what a process without one saves.
    pub rootless: bool,
}

impl Check {
    #[must_use]
    pub fn ok(&self) -> bool {
        self.rc == 0 && !self.rootless
    }

    /// One line: `error 4: Database is empty -> OK; Database initialization
    /// failed with error 4`.
    #[must_use]
    pub fn summary(&self) -> String {
        if self.ok() {
            return format!("opens ({} functions)", self.functions.unwrap_or(0));
        }
        if self.rootless {
            return "it opens without its root node: no input file, processor or hashes".into();
        }
        let why: Vec<&str> = self.log.iter().map(String::as_str).collect();
        if self.rc < 0 {
            return why.join("; "); // IDA ended the process: its words only
        }
        format!("error {}: {}", self.rc, why.join("; "))
    }
}

const SCRIPT: &str = r#"
import sys
import idapro
path, log = sys.argv[1], sys.argv[2]
rc = idapro.open_database(path, False, "-L" + log)
print("rc", rc, flush=True)
if rc == 0:
    import ida_funcs
    import ida_netnode
    print("functions", ida_funcs.get_func_qty(), flush=True)
    print("root", int(ida_netnode.netnode("Root Node", 0, False).index() != ida_netnode.BADNODE), flush=True)
    idapro.close_database(False)
"#;

/// The Python ida-nexus runs with (its launcher's `#!`), which has idalib.
pub fn python(nexus: &Path) -> PathBuf {
    let launcher = if nexus.components().count() > 1 {
        Some(nexus.to_path_buf())
    } else {
        std::env::var_os("PATH").and_then(|p| {
            std::env::split_paths(&p)
                .map(|d| d.join(nexus))
                .find(|c| c.is_file())
        })
    };
    let mut head = String::new();
    if let Some(l) = launcher
        && let Ok(mut f) = std::fs::File::open(l)
    {
        let mut buf = [0u8; 256];
        let n = f.read(&mut buf).unwrap_or(0);
        head = String::from_utf8_lossy(&buf[..n]).into_owned();
    }
    head.strip_prefix("#!")
        .and_then(|l| l.lines().next())
        .and_then(|l| l.split_whitespace().next())
        .filter(|p| !p.ends_with("/env"))
        .map_or_else(|| PathBuf::from("python3"), PathBuf::from)
}

/// Open `idb` in a scratch directory under rda's cache and report. `wait`
/// bounds the child. One that opens without its root node is opened again,
/// a moment later: the open may have lost it, not the save.
pub fn check(idb: &Path, nexus: &Path, wait: Duration) -> Result<Check> {
    let c = check_once(idb, nexus, wait)?;
    if !c.rootless {
        return Ok(c);
    }
    std::thread::sleep(AGAIN);
    check_once(idb, nexus, wait)
}

/// How long before a database that opened without its root node is opened
/// again.
pub const AGAIN: Duration = Duration::from_secs(2);

/// The folders in the cache's `kind` (`check`, `fresh`) whose process, the
/// number each begins with, was killed: each holds a database it needed for
/// itself alone.
#[must_use]
pub fn leftovers(kind: &str) -> Vec<PathBuf> {
    std::fs::read_dir(crate::pkg::cache_dir().join(kind))
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str()?.split_once('-')?.0.parse().ok())
                .is_some_and(|pid| crate::worker::starttime(pid).is_none())
        })
        .collect()
}

fn check_once(idb: &Path, nexus: &Path, wait: Duration) -> Result<Check> {
    for dir in leftovers("check") {
        let _ = std::fs::remove_dir_all(dir);
    }
    let dir = crate::pkg::cache_dir().join("check").join(format!(
        "{}-{}",
        std::process::id(),
        crate::pkg::nanos()
    ));
    std::fs::create_dir_all(&dir).map_err(|e| Error::Other(format!("{}: {e}", dir.display())))?;
    crate::interrupt::install();
    let copy = dir.join("check.i64");
    let log = dir.join("ida.log");
    let result = (|| {
        // a link: IDA only reads the file and unpacks beside it, and a save
        // made meanwhile is another file. On another file system, a copy
        std::fs::hard_link(idb, &copy)
            .or_else(|_| std::fs::copy(idb, &copy).map(drop))
            .map_err(|e| Error::Other(format!("copy {}: {e}", idb.display())))?;
        let mut cmd = Command::new(python(nexus));
        cmd.arg("-I")
            .arg("-c")
            .arg(SCRIPT)
            .arg(&copy)
            .arg(&log)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0); // the terminal's Ctrl-C is rda's to take
        // SAFETY: prctl is async-signal-safe. rda killed, or ended by a
        // second Ctrl-C, takes the child with it.
        unsafe {
            cmd.pre_exec(|| {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                Ok(())
            });
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| Error::NoIda(format!("idalib's Python: {e}")))?;
        let t0 = Instant::now();
        let status = loop {
            if let Some(s) = child.try_wait().ok().flatten() {
                break s;
            }
            if crate::interrupt::requested() {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::Interrupted);
            }
            if t0.elapsed() > wait {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::Ida(format!(
                    "IDA took over {} s to open {}",
                    wait.as_secs(),
                    idb.display()
                )));
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        // stopped from outside (out of memory, a logout): that says nothing
        // of the save. IDA's own crash on it (SIGSEGV, SIGABRT) does.
        if let Some(sig) = status.signal()
            && [libc::SIGKILL, libc::SIGTERM, libc::SIGINT, libc::SIGHUP].contains(&sig)
        {
            return Err(Error::Ida(format!(
                "the IDA process opening {} was stopped (signal {sig})",
                idb.display()
            )));
        }
        let mut out = String::new();
        if let Some(mut so) = child.stdout.take() {
            let _ = so.read_to_string(&mut out);
        }
        let field = |k: &str| {
            out.lines()
                .find_map(|l| l.strip_prefix(k)?.trim().parse::<i64>().ok())
        };
        let text = std::fs::read_to_string(&log).unwrap_or_default();
        // No rc: IDA gave up on the file and ended the process ("FATAL
        // ERROR: … is corrupted"), its log says why; with no log either,
        // idalib never ran (no Python with it, a licence problem), which
        // says nothing about the database.
        let rc = match field("rc ") {
            Some(rc) => rc,
            None if !text.trim().is_empty() => -1,
            None => {
                return Err(Error::NoIda(format!(
                    "idalib's Python ({}) did not open anything",
                    python(nexus).display()
                )));
            }
        };
        let tail = reasons(&text);
        // IDA names the copy it opened: the database it stands for, instead
        let (copy_s, idb_s) = (copy.display().to_string(), idb.display().to_string());
        let tail: Vec<String> = tail.iter().map(|l| l.replace(&copy_s, &idb_s)).collect();
        Ok(Check {
            rc,
            functions: field("functions ").and_then(|n| u64::try_from(n).ok()),
            log: tail.iter().rev().take(3).rev().cloned().collect(),
            rootless: rc == 0 && field("root ") == Some(0),
        })
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result
}

/// IDA's log lines that say why, without its chatter: the memory table,
/// "Flushing buffers", and the " -> OK" headless IDA appends to each
/// message it answered itself.
fn reasons(log: &str) -> Vec<String> {
    log.lines()
        .map(|l| l.trim().trim_end_matches("-> OK").trim_end())
        .filter(|l| {
            !l.is_empty()
                && !l.starts_with('-')
                && !l.starts_with("Flushing buffers")
                && !l.contains("memory")
                && !l.contains("pages size")
        })
        .map(str::to_string)
        .collect()
}

/// What to do when idalib itself didn't start, from what its Python
/// printed: IDA isn't set up for it yet. `idadir`: `$IDADIR`.
#[must_use]
pub fn not_set_up(printed: &str, idadir: Option<&OsStr>) -> Option<String> {
    if printed.contains("Cannot load IDA library file") {
        Some(match idadir {
            // idalib asks it first
            Some(d) => format!(
                "$IDADIR is {}, where idalib finds no IDA: set it to IDA's directory, or unset it",
                d.display()
            ),
            None => format!(
                "idalib doesn't know where IDA is: run `{ACTIVATE}` once, IDA being its directory"
            ),
        })
    } else if printed.contains("License not yet accepted") {
        Some(
            "IDA's licence agreement isn't accepted yet: start IDA itself once, and accept it"
                .into(),
        )
    } else {
        None
    }
}

/// Tells idalib where IDA is (`docs/INSTALL.md`, "Set up idalib").
pub const ACTIVATE: &str = "python IDA/idalib/python/py-activate-idalib.py";

/// What a worker's log says went wrong as IDA loaded a file: the last
/// message headless IDA answered itself (` -> OK`, on its line or the next),
/// but for the advice some end with ("Please check our web site …").
#[must_use]
pub fn refusal(log: &str) -> Option<String> {
    let mut last = None;
    let mut before = "";
    for l in log.lines().map(str::trim) {
        let advice = l.starts_with("Please ");
        if let Some(m) = l.strip_suffix("-> OK") {
            let m = m.trim();
            last = Some(if m.is_empty() || advice { before } else { m });
        }
        if !advice {
            before = l;
        }
    }
    last.filter(|m| !m.is_empty())
        .map(|m| m.trim_end_matches('.').to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_idalib_not_set_up_says_what_to_run() {
        let how = not_set_up(
            "ImportError: Cannot load IDA library file libidalib.so. Please make sure you are using",
            None,
        );
        assert!(how.unwrap().contains("py-activate-idalib.py"));
        let how = not_set_up("Cannot load IDA library file", Some(OsStr::new("/gone")));
        assert!(how.unwrap().contains("$IDADIR is /gone"));
        let how = not_set_up("License not yet accepted, cannot run in batch mode", None);
        assert!(how.unwrap().contains("accept it"));
        assert_eq!(
            not_set_up("Undefined or unknown machine type 258.", None),
            None
        );
    }

    #[test]
    fn a_refusal_is_the_last_message_ida_answered() {
        let log = "Loading file '/x' into database...
Detected file format: ELF64 for Unknown CPU [258] (Shared object)
Undefined or unknown machine type 258.
 -> OK
Flushing buffers, please wait...ok
Database initialization failed with error 4
";
        assert_eq!(
            refusal(log).as_deref(),
            Some("Undefined or unknown machine type 258")
        );
        assert_eq!(
            refusal("Database is empty -> OK\n").as_deref(),
            Some("Database is empty")
        );
        assert_eq!(refusal("Loading file\n"), None);
        let log = "The processor type 'nosuch' is not included in the installed version of IDA.
Please check our web site for more information.
 -> OK
";
        assert_eq!(
            refusal(log).as_deref(),
            Some("The processor type 'nosuch' is not included in the installed version of IDA")
        );
    }

    #[test]
    fn reasons_leave_out_idas_chatter() {
        // headless IDA's log of a save without a root node
        let log = "  bytes   pages size description
--------- ----- ---- --------------------------------------------
 30924800  3775 8192 allocating memory for b-tree...
 48365568  5904 8192 allocating memory for virtual array...
-----------------------------------------------------------------
 79552512            total memory allocated
Database is empty -> OK
Oops! internal error 1228 occurred. -> OK
Flushing buffers, please wait...ok
";
        assert_eq!(
            reasons(log),
            ["Database is empty", "Oops! internal error 1228 occurred."]
        );
        let c = Check {
            rc: -1,
            functions: None,
            log: reasons(log),
            rootless: false,
        };
        assert_eq!(
            c.summary(),
            "Database is empty; Oops! internal error 1228 occurred."
        );
        // one that opens without its root node is no good either
        let c = Check {
            rc: 0,
            functions: Some(9),
            log: Vec::new(),
            rootless: true,
        };
        assert!(!c.ok());
        assert_eq!(
            c.summary(),
            "it opens without its root node: no input file, processor or hashes"
        );
    }
}
