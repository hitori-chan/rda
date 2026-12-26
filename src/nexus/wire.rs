//! HTTP/1.1 over std `TcpStream`: one request per connection, bodies framed
//! by `Content-Length`.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use serde_json::Value as Json;

use super::Instance;
use crate::error::{Error, Result};

/// An HTTP reply: status and JSON body.
#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    pub body: Json,
}

pub(super) fn connect(inst: &Instance, timeout: Option<Duration>) -> Result<TcpStream> {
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
pub(super) fn cut_off(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::UnexpectedEof
    )
}

pub(super) fn read_head(r: &mut impl BufRead) -> std::io::Result<(u16, usize)> {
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
pub(super) fn wait_answer(s: &TcpStream, watch: &mut dyn FnMut() -> Option<Error>) -> Result<()> {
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
    pub(super) fn head(&self, method: &str, path: &str, len: usize, accept: &str) -> String {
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
