//! `diff data`: bytes, or the pointers in a table by what they point to.

use serde_json::{Value as Json, json};

use crate::app::App;
use crate::cli::QueryOpts;
use crate::cmds::{Sessions, list_local, usage};
use crate::error::Result;
use crate::hex;
use crate::say;
use crate::session::Session;

pub(super) fn diff_data(
    app: &App,
    sessions: &mut Sessions,
    target: &str,
    len: usize,
    vs: Option<&str>,
    vs_addr: Option<&str>,
    q: &QueryOpts,
) -> Result<String> {
    if len == 0 || len > 1 << 20 {
        return Err(usage("LEN: 1 to 1048576 bytes"));
    }
    let read = |s: &Session, t: &str| -> Result<(String, Vec<u8>)> {
        let r = s.call("mem_read", json!({"target": t, "size": len}), None)?;
        let d = &r.value["data"];
        let hex = d["hex"].as_str().unwrap_or_default();
        let bytes = (0..hex.len() / 2)
            .filter_map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok())
            .collect();
        Ok((d["address"].as_str().unwrap_or_default().to_string(), bytes))
    };
    let here = app.db()?;
    let (aa, a) = read(sessions.get_db(app, &here)?, target)?;
    let there = vs.map(|v| app.resolve(v)).transpose()?.unwrap_or(here);
    let (ab, b) = read(sessions.get_db(app, &there)?, vs_addr.unwrap_or(target))?;
    let base_a = u64::from_str_radix(&aa, 16).unwrap_or(0);
    let base_b = u64::from_str_radix(&ab, 16).unwrap_or(0);
    let mut rows = Vec::new();
    let n = a.len().max(b.len());
    let mut i = 0;
    while i < n {
        if a.get(i) == b.get(i) {
            i += 1;
            continue;
        }
        let start = i;
        while i < n && a.get(i) != b.get(i) {
            i += 1;
        }
        let hex = |v: &[u8], r: std::ops::Range<usize>| -> String {
            v.get(r.start.min(v.len())..r.end.min(v.len()))
                .map_or_default(hex::encode)
        };
        rows.push(json!({
            "offset": format!("{start:#x}"),
            "address": format!("{:08x}", base_a + start as u64),
            "other_address": (base_b != base_a).then(|| format!("{:08x}", base_b + start as u64)),
            "size": i - start,
            "bytes": hex(&a, start..i),
            "other_bytes": hex(&b, start..i),
        }));
    }
    if rows.is_empty() {
        return Ok(crate::cmds::message(
            app,
            &format!("the {n} bytes are the same"),
        ));
    }
    list_local(app, rows, q, false)
}

/// `diff data --as ptr`: LEN bytes of pointers on each side, slot by slot,
/// compared by what they point to (`name+0xoff`), so a table moved or
/// relinked between builds shows only what changed. Slots that hold
/// another image's address on both sides (nothing names them) are left out.
pub(super) fn diff_ptrs(
    app: &App,
    sessions: &mut Sessions,
    target: &str,
    len: usize,
    vs: Option<&str>,
    vs_addr: Option<&str>,
    q: &QueryOpts,
) -> Result<String> {
    let read = |s: &Session, t: &str| -> Result<Vec<Json>> {
        let width = s.call("info", json!({}), None)?.value["data"]["bits"]
            .as_u64()
            .unwrap_or(64)
            / 8;
        let n = len.div_ceil(usize::try_from(width).unwrap_or(8));
        let r = s.call(
            "mem_read",
            json!({"target": t, "as": "ptr", "n": n, "limit": 0}),
            None,
        )?;
        Ok(r.value["rows"].as_array().cloned().unwrap_or_default())
    };
    let here = app.db()?;
    let a = read(sessions.get_db(app, &here)?, target)?;
    let there = vs.map(|v| app.resolve(v)).transpose()?.unwrap_or(here);
    let b = read(sessions.get_db(app, &there)?, vs_addr.unwrap_or(target))?;
    let what = |r: Option<&Json>| -> Option<String> {
        let r = r?;
        r.get("target")
            .and_then(Json::as_str)
            .filter(|t| !t.starts_with("ext_")) // another image's code, unnamed here
            .map(str::to_string)
            .or_else(|| {
                (r["value"].as_str() == Some("00000000") || r["value"] == "0").then(|| "0".into())
            })
    };
    let mut rows = Vec::new();
    let mut unnamed = 0;
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (a.get(i), b.get(i));
        let (wx, wy) = (what(x), what(y));
        if wx.is_none() && wy.is_none() && x.is_some() && y.is_some() {
            unnamed += 1;
            continue;
        }
        if wx == wy {
            continue;
        }
        let pick =
            |r: Option<&Json>, k: &str| r.and_then(|r| r.get(k)).cloned().unwrap_or(Json::Null);
        rows.push(json!({
            "offset": pick(x.or(y), "offset"),
            "address": pick(x, "address"),
            "target": wx.map_or_else(|| pick(x, "value"), Json::from),
            "other_address": pick(y, "address"),
            "other_target": wy.map_or_else(|| pick(y, "value"), Json::from),
        }));
    }
    if unnamed > 0 {
        say::note(
            app.cli.quiet,
            &format!(
                "{unnamed} slots hold addresses nothing names on both sides (another image's): not compared"
            ),
        );
    }
    if rows.is_empty() {
        return Ok(crate::cmds::message(
            app,
            "the pointers point to the same things",
        ));
    }
    list_local(app, rows, q, false)
}
