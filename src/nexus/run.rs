//! What rda asks of a process: Python to run, its operation cancelled, a
//! save, an end.

use std::time::{Duration, Instant};

use serde_json::{Value as Json, json};

use super::{Instance, instances};
use crate::error::{Error, Result};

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
}
