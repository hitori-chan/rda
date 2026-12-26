//! What `rda open` says of the database it opened: its row, and the notes
//! about what the row can't show.

use serde_json::{Map, Value as Json, json};

use super::aliases::Called;
use super::target::Target;
use crate::app::App;
use crate::error::Result;
use crate::session::Session;
use crate::workspace::{self, Entry};
use crate::{fat, say};

/// `info`'s file type for a file in no format IDA knows.
const RAW: &str = "Binary file";

/// `open`'s row; `info`: what `rda info` says of the database.
pub(super) fn row(t: &Target, called: &Called, info: &Json) -> Map<String, Json> {
    let db = &t.db;
    let mut row = Map::new();
    let mut put = |k: &str, v: Json| row.insert(k.into(), v);
    put("database", json!(called.name));
    if called.default {
        put("default", json!(true));
    }
    if let Some(f) = &called.recorded {
        put("recorded", json!(f.display().to_string()));
    }
    put("input", json!(db.input.display().to_string()));
    if let Some(slice) = &db.slice {
        put("arch", json!(slice.arch));
    }
    put("idb", json!(db.idb.display().to_string()));
    for k in [
        "sha256",
        "processor",
        "file_type",
        "functions",
        "segments",
        "images",
    ] {
        if let Some(v) = info.get(k) {
            put(k, v.clone());
        }
    }
    // what the recovery passes found, as they say it (`rda info` has all of it)
    for found in info["shown"].as_array().into_iter().flatten() {
        if let (Some(k), Some(v)) = (found[0].as_str(), found.get(1)) {
            put(k, v.clone());
        }
    }
    row
}

/// A kext's addresses in the kernel and other kexts have no names until
/// `sym copy` brings them.
pub(super) fn note_unnamed(
    app: &App,
    s: &Session,
    t: &Target,
    called: &Called,
    info: &Json,
) -> Result<()> {
    let kext = text(info, "file_type").contains("KEXT_BUNDLE");
    let calls_out = info["recovered"]["extern_targets"].as_u64() > Some(0);
    if !kext || !calls_out || t.db.cache.is_some() {
        return Ok(());
    }
    let found = s.call("sym_ext", json!({}), None)?.value;
    let out = found["data"]["addresses"].as_array().map_or(0, Vec::len);
    if out > 0 {
        say::note(
            app.cli.quiet,
            &format!(
                "it uses {out} addresses in other images (the kernel's, other kexts'), unnamed here (ext_…): \
                 `rda -d {} sym copy KC` names them from the kernelcache file, or a database of it",
                say::shell_word(&called.name)
            ),
        );
    }
    Ok(())
}

/// A file in no format IDA knows was read as raw bytes, for a processor and
/// at an address nobody named.
pub(super) fn note_raw(app: &App, t: &Target, info: &Json) {
    if text(info, "file_type") != RAW {
        return;
    }
    say::note(
        app.cli.quiet,
        &format!(
            "IDA knows no format in {}: it read raw bytes as {} code at {}. For a firmware image, name both: `rda open {} --fresh --processor arm:ARMv7-M --base 0x8000000`",
            t.entry.path.display(),
            text(info, "processor"),
            text(info, "min_address"),
            t.word(app)
        ),
    );
}

/// IDA took a fat file's first slice without a word about the others.
pub(super) fn note_slices(app: &App, t: &Target) {
    if t.entry.arch.is_some() {
        return;
    }
    let Some(slices @ [first, other, ..]) = t.slices.as_deref() else {
        return;
    };
    let other = &other.arch;
    say::note(
        app.cli.quiet,
        &format!(
            "{} is a fat Mach-O of {}: IDA opened {}, the first; `rda open {} --arch {other}` opens {other} (alias {})",
            t.entry.path.display(),
            fat::names(slices),
            first.arch,
            t.word(app),
            workspace::alias_for(&Entry {
                arch: Some(other.clone()),
                ..t.entry.clone()
            })
        ),
    );
}

fn text<'a>(info: &'a Json, k: &str) -> &'a str {
    info[k].as_str().unwrap_or_default()
}
