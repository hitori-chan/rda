//! A lease: a `text/event-stream` kept open, for as long as a command needs
//! the process.

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::Duration;

use serde_json::{Value as Json, json};

use super::Instance;
use super::wire::{connect, cut_off, read_head, wait_answer};
use crate::error::{Error, Result};
use crate::pkg;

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
pub(super) fn random_suffix() -> Result<String> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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
}
