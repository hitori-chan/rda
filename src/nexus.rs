//! ida-nexus, protocol 11: finding the IDA process that holds a database,
//! leases, `execute_python`, cancellation, and spawning a headless worker.
//! HTTP/1.1 over std `TcpStream`: one request per connection, bodies framed
//! by `Content-Length`; a lease is a `text/event-stream` kept open.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value as Json, json};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::pkg;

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

/// An HTTP reply: status and JSON body.
#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    pub body: Json,
}

fn connect(inst: &Instance, timeout: Option<Duration>) -> Result<TcpStream> {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], inst.port));
    let s = match timeout {
        Some(t) => TcpStream::connect_timeout(&addr, t),
        None => TcpStream::connect(addr),
    }
    .map_err(|e| {
        if e.kind() != std::io::ErrorKind::ConnectionRefused {
            return Error::Ida(format!("connect to IDA on port {}: {e}", inst.port));
        }
        // its record is there and its server is not: it saves and exits,
        // or it died
        if crate::worker::starttime(inst.pid).is_some() {
            Error::Leaving
        } else {
            Error::Ida(format!(
                "the IDA process (pid {}) is gone: the next command opens the database again, and says how it ended",
                inst.pid
            ))
        }
    })?;
    s.set_nodelay(true).ok();
    Ok(s)
}

/// The connection ended with no answer. As a process stops listening, the
/// kernel resets those it had not taken yet.
fn cut_off(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::UnexpectedEof
    )
}

fn read_head(r: &mut impl BufRead) -> std::io::Result<(u16, usize)> {
    let mut line = String::new();
    r.read_line(&mut line)?;
    if line.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "IDA closed the connection",
        ));
    }
    let status: u16 = line
        .split(' ')
        .nth(1)
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    let mut len = 0usize;
    loop {
        line.clear();
        r.read_line(&mut line)?;
        if line == "\r\n" || line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            len = v.trim().parse().unwrap_or(0);
        }
    }
    Ok((status, len))
}

/// A read that ran out of time (`WouldBlock` is how Linux reports a
/// socket's read timeout: "Resource temporarily unavailable").
fn timed_out(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    )
}

/// Wait for the first byte of IDA's answer. An IDA process whose main
/// thread runs native code for another command (a long decompile, a
/// script) answers nothing until it ends: its HTTP server is Python.
/// `watch` is asked every half second whether to give up (its error).
/// A signal (Ctrl-C) stops the wait.
fn wait_answer(s: &TcpStream, watch: &mut dyn FnMut() -> Option<Error>) -> Result<()> {
    let mut b = [0u8; 1];
    s.set_read_timeout(Some(Duration::from_millis(500))).ok();
    loop {
        match s.peek(&mut b) {
            Ok(_) => return Ok(()),
            // a socket with a read timeout isn't restarted after a signal
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                if crate::interrupt::requested() {
                    return Err(Error::Interrupted);
                }
            }
            Err(e) if timed_out(&e) => {
                if crate::interrupt::requested() {
                    return Err(Error::Interrupted);
                }
                if let Some(e) = watch() {
                    return Err(e);
                }
            }
            Err(e) if cut_off(&e) => return Err(Error::Leaving),
            Err(e) => return Err(Error::Ida(format!("read reply: {e}"))),
        }
    }
}

impl Instance {
    fn head(&self, method: &str, path: &str, len: usize, accept: &str) -> String {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {}\r\n\
             Accept: {accept}\r\nContent-Type: application/json\r\nContent-Length: {len}\r\n\
             Connection: close\r\n\r\n",
            self.port, self.token
        )
    }

    /// One request; `timeout` bounds the whole exchange (None: wait).
    pub fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Json>,
        timeout: Option<Duration>,
    ) -> Result<Reply> {
        let body = body.map_or_default(Json::to_string);
        let mut s = connect(self, timeout.or(Some(Duration::from_secs(5))))?;
        s.set_read_timeout(timeout).ok();
        s.set_write_timeout(timeout).ok();
        let mut req = self
            .head(method, path, body.len(), "application/json")
            .into_bytes();
        req.extend_from_slice(body.as_bytes());
        s.write_all(&req)
            .map_err(|e| Error::Ida(format!("send to IDA: {e}")))?;
        let mut r = BufReader::new(s);
        let (status, len) = read_head(&mut r).map_err(|e| {
            if timed_out(&e) {
                Error::Ida(format!("IDA did not answer {path} in time"))
            } else {
                Error::Ida(format!("read reply: {e}"))
            }
        })?;
        let mut buf = vec![0u8; len];
        r.read_exact(&mut buf)
            .map_err(|e| Error::Ida(format!("read reply body: {e}")))?;
        let body = if buf.is_empty() {
            Json::Null
        } else {
            serde_json::from_slice(&buf)
                .unwrap_or_else(|_| Json::String(String::from_utf8_lossy_owned(buf)))
        };
        Ok(Reply { status, body })
    }

    /// `GET /health`: the instance is the one its record names.
    #[must_use]
    pub fn healthy(&self) -> bool {
        self.request("GET", "/health", None, Some(Duration::from_millis(1500)))
            .is_ok_and(|r| {
                r.status == 200
                    && r.body.get("record_id").and_then(Json::as_str) == Some(&self.record_id)
            })
    }

    /// The token for an in-IDA keeper lease on this same instance.
    #[must_use]
    pub fn token(&self) -> &str {
        &self.token
    }
}

/// A lease: an open `/health?sse=1` stream. While any lease is open a
/// managed worker stays up; when the last one goes, its `keepalive`
/// decides how long the worker lingers.
pub struct Lease {
    pub id: String,
    stream: TcpStream,
}

impl Lease {
    /// `watch`: asked every half second while the IDA process doesn't
    /// answer (busy with another command) whether to give up.
    pub fn open(
        inst: &Instance,
        keepalive: u32,
        watch: &mut dyn FnMut() -> Option<Error>,
    ) -> Result<Lease> {
        let id = format!("rda-{}-{:x}", std::process::id(), pkg::nanos());
        let mut s = connect(inst, Some(Duration::from_secs(5)))?;
        let path = format!("/health?sse=1&lease_id={id}&keepalive={keepalive}");
        // nothing was asked of IDA yet: one that hangs up is on its way out
        let failed = |e: std::io::Error| {
            if cut_off(&e) {
                Error::Leaving
            } else {
                Error::Ida(format!("open lease: {e}"))
            }
        };
        s.write_all(inst.head("GET", &path, 0, "text/event-stream").as_bytes())
            .map_err(failed)?;
        wait_answer(&s, watch)?;
        s.set_read_timeout(Some(Duration::from_secs(10))).ok();
        let mut r = BufReader::new(s.try_clone().map_err(|e| Error::Ida(e.to_string()))?);
        let (status, len) = read_head(&mut r).map_err(failed)?;
        if status != 200 {
            let mut buf = vec![0u8; len];
            r.read_exact(&mut buf).ok();
            let body: Json = serde_json::from_slice(&buf).unwrap_or(Json::Null);
            let code = body
                .pointer("/error/code")
                .and_then(Json::as_str)
                .unwrap_or("");
            return Err(if code == "instance_draining" {
                Error::Leaving
            } else {
                Error::Ida(format!("IDA refused a lease ({status}): {body}"))
            });
        }
        // The first event is `health`: the lease is in place.
        let mut line = String::new();
        let mut seen = false;
        loop {
            line.clear();
            let n = r
                .read_line(&mut line)
                .map_err(|e| Error::Ida(format!("lease: {e}")))?;
            if n == 0 {
                return Err(Error::Ida("IDA closed the lease stream".into()));
            }
            if line.starts_with("event: health") {
                seen = true;
            } else if seen && line.trim().is_empty() {
                break;
            }
        }
        s.set_read_timeout(None).ok();
        Ok(Lease { id, stream: s })
    }

    /// Release with the lease's keepalive; never fails the command. The
    /// reply is waited for (up to a second): a request still unread when
    /// the process exits may be lost, and its lease then stays until IDA
    /// notices the stream gone.
    pub fn release(self, inst: &Instance) {
        let body = json!({"lease_id": self.id}).to_string();
        if let Ok(mut s) = connect(inst, Some(Duration::from_secs(1))) {
            let mut req = inst
                .head("POST", "/release_lease", body.len(), "application/json")
                .into_bytes();
            req.extend_from_slice(body.as_bytes());
            if s.write_all(&req).is_ok() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(1)));
                let mut buf = [0u8; 256];
                let _ = s.read(&mut buf);
            }
        }
        let _ = self.stream.shutdown(Shutdown::Both);
    }
}

/// Six random hex digits, which name a worker's record and its log. Not
/// the clock's: processes that read it at once get the same (an HPET's).
fn random_suffix() -> Result<String> {
    let mut b = [0u8; 3];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .map_err(|e| Error::Other(format!("read /dev/urandom: {e}")))?;
    Ok(crate::hex::encode(&b))
}

/// A fresh operation id (for `/cancel_operation`).
#[must_use]
pub fn operation_id() -> String {
    format!("rda-op-{}-{:x}", std::process::id(), pkg::nanos())
}

/// What `/execute_python` returned: the value of the code's last
/// expression, and what it printed.
#[derive(Debug)]
pub struct Executed {
    pub result: Json,
    pub stdout: String,
    pub stderr: String,
}

/// IDA's limit for an execution that has none: ida-nexus takes a request
/// without one for 60 s and refuses 0, so none is a long one.
const NO_LIMIT: f64 = 1e9;

/// The body of `POST /execute_python`.
fn execute_body(
    lease: &str,
    code: &str,
    op: &str,
    label: &str,
    timeout: Option<f64>,
    flush: bool,
) -> Json {
    let mut body = json!({
        "code": code,
        "lease_id": lease,
        "operation_id": op,
        "operation_label": label,
        "timeout": timeout.unwrap_or(NO_LIMIT),
    });
    if flush {
        body["flush_database"] = Json::Bool(true);
    }
    body
}

/// `POST /execute_python`. `timeout` is IDA's limit for the execution
/// itself (seconds; None: none); the socket waits as long as the queue
/// does.
pub fn execute(
    inst: &Instance,
    lease: &str,
    code: &str,
    op: &str,
    label: &str,
    timeout: Option<f64>,
    flush: bool,
) -> Result<Executed> {
    let body = execute_body(lease, code, op, label, timeout, flush);
    let r = inst.request("POST", "/execute_python", Some(&body), None)?;
    if r.body.get("ok").and_then(Json::as_bool) == Some(true) {
        let res = r.body.get("result").cloned().unwrap_or(Json::Null);
        let s = |k: &str| res.get(k).and_then(Json::as_str).unwrap_or("").to_string();
        return Ok(Executed {
            stdout: s("stdout"),
            stderr: s("stderr"),
            result: res.get("result").cloned().unwrap_or(Json::Null),
        });
    }
    let err = r.body.get("error").cloned().unwrap_or(Json::Null);
    let code = err.get("code").and_then(Json::as_str).unwrap_or("");
    let msg = err
        .get("message")
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_string();
    Err(match code {
        "operation_cancelled" => Error::Interrupted,
        "operation_timeout" => Error::Remote(crate::error::Remote {
            code: "timeout".into(),
            msg: format!("IDA stopped the call after {:.0} s", timeout.unwrap_or(0.0)),
            hint: Some("pass --timeout SECS (0: no limit), or narrow the request".into()),
            address: None,
        }),
        "execution_failed" => {
            let tb = err.get("traceback").and_then(Json::as_str).unwrap_or("");
            Error::Other(format!(
                "in IDA: {msg}{}",
                if tb.is_empty() {
                    String::new()
                } else {
                    format!("\n{tb}")
                }
            ))
        }
        "instance_draining" => {
            Error::Ida("the IDA process is shutting down; run the command again".into())
        }
        "" => Error::Ida(format!("IDA answered {}: {}", r.status, r.body)),
        _ => Error::Ida(format!("IDA: {code}: {msg}")),
    })
}

/// `POST /wait_autoanalysis`: returns when IDA's initial analysis is done.
pub fn wait_analysis(inst: &Instance, lease: &str, op: &str, timeout: f64) -> Result<Json> {
    let body = json!({"lease_id": lease, "operation_id": op, "timeout": timeout});
    let r = inst.request("POST", "/wait_autoanalysis", Some(&body), None)?;
    if r.status == 200 {
        return Ok(r.body);
    }
    let code = r
        .body
        .pointer("/error/code")
        .and_then(Json::as_str)
        .unwrap_or("");
    Err(match code {
        "operation_cancelled" | "analysis_cancelled" => Error::Interrupted,
        "operation_timeout" => Error::Ida(format!(
            "IDA's analysis did not finish in {timeout} s; it goes on in the background: run the command again later, or raise timeout.open"
        )),
        _ => Error::Ida(format!("waiting for analysis: {}", r.body)),
    })
}

/// What ida-nexus says of what it didn't do.
fn refusal(body: &Json) -> String {
    let error = body.get("error").unwrap_or(body);
    let text = error.get("message").and_then(Json::as_str);
    text.map_or_else(|| error.to_string(), str::to_string)
}

/// `POST /save_database`.
pub fn save(inst: &Instance, lease: &str) -> Result<Json> {
    let r = inst.request(
        "POST",
        "/save_database",
        Some(&json!({"lease_id": lease})),
        Some(Duration::from_secs(600)),
    )?;
    if r.body.get("ok").and_then(Json::as_bool) == Some(true) {
        return Ok(r.body.get("result").cloned().unwrap_or(Json::Null));
    }
    Err(Error::Ida(format!("save: {}", refusal(&r.body))))
}

/// `POST /shutdown_database`: the IDA process saves (or not) and exits.
/// ida-nexus refuses while another request is in flight or another lease
/// is open: retried for up to `patience`. Its exit may reset the
/// connection before the answer is read: asked again, it is gone or on its
/// way out. False: so it was, and what it saved it didn't say.
pub fn shutdown(inst: &Instance, lease: &str, save: bool, patience: Duration) -> Result<bool> {
    let t0 = Instant::now();
    let mut lost: Option<Instant> = None;
    loop {
        let r = inst.request(
            "POST",
            "/shutdown_database",
            Some(&json!({"lease_id": lease, "save": save})),
            Some(Duration::from_secs(if lost.is_some() { 2 } else { 30 })),
        );
        let r = match r {
            Ok(r) => r,
            Err(Error::Leaving) if lost.is_some() => return Ok(false),
            Err(e @ (Error::Leaving | Error::Interrupted)) => return Err(e),
            Err(e) => {
                if !instances().iter().any(|i| i.record_id == inst.record_id) {
                    return Ok(false);
                }
                if lost.get_or_insert_with(Instant::now).elapsed() > Duration::from_secs(2) {
                    return Err(e);
                }
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        if r.body.get("ok").and_then(Json::as_bool) == Some(true) {
            return Ok(true);
        }
        let code = r.body.pointer("/error/code").and_then(Json::as_str);
        // busy: a request in flight; shared: another lease, which ends when
        // released or when IDA notices its client gone (5-10 s)
        if matches!(code, Some("instance_busy" | "instance_shared")) && t0.elapsed() < patience {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        }
        if code == Some("instance_draining") {
            if lost.is_some() {
                return Ok(false);
            }
            return Err(Error::Leaving); // another close, or its idle exit
        }
        if matches!(code, Some("instance_busy" | "instance_shared")) {
            return Err(Error::Busy {
                msg: format!(
                    "another command was using the database for {}: it stays open",
                    crate::worker::span(patience.as_secs_f64())
                ),
                tips: vec!["`rda status` shows what runs; close it when that ends".into()],
            });
        }
        return Err(Error::Ida(format!("close: {}", refusal(&r.body))));
    }
}

/// `POST /cancel_operation`: stops a queued or running operation.
pub fn cancel(inst: &Instance, lease: &str, op: &str) {
    let _ = inst.request(
        "POST",
        "/cancel_operation",
        Some(&json!({"lease_id": lease, "operation_id": op})),
        Some(Duration::from_secs(3)),
    );
}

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
            crate::session::note(
                quiet,
                &format!("another rda is opening {}: waiting for it", idb.display()),
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Waiting for another rda is said after this.
const WAITING: Duration = Duration::from_secs(3);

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
            crate::session::note(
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
    #[test]
    fn an_execution_without_a_limit_has_a_long_one() {
        // ida-nexus gives a request without a timeout 60 s, and refuses 0
        let b = super::execute_body("l", "c", "o", "x", None, false);
        assert!(b["timeout"].as_f64().unwrap() >= 1e9);
        let b = super::execute_body("l", "c", "o", "x", Some(5.0), true);
        assert_eq!(b["timeout"], 5.0);
        assert_eq!(b["flush_database"], true);
    }

    use super::*;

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

    /// A process on its way out stops listening: with a connection it
    /// hadn't taken yet, or that it took and leaves without an answer.
    #[test]
    fn one_that_hangs_up_before_the_lease_is_leaving() {
        for takes in [false, true] {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let inst = Instance::from_record(&json!({
                "record_id": "1-abcdef", "pid": std::process::id(),
                "port": l.local_addr().unwrap().port(), "token": "t", "idb_key": "k",
            }))
            .unwrap();
            let server = std::thread::spawn(move || {
                let taken = takes.then(|| l.accept().unwrap());
                std::thread::sleep(Duration::from_millis(200));
                drop((taken, l));
            });
            let r = Lease::open(&inst, 1, &mut || None);
            assert!(matches!(r, Err(Error::Leaving)), "{takes}");
            server.join().unwrap();
        }
    }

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
