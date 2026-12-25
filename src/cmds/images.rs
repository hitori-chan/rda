//! Whose a name is, by the file it came from. A thinned kext's database
//! calls into the kernel by address, and its names for those are the
//! kernelcache's own symbols (`rda sym copy`, or a script before there was
//! one). Since 0.42 a database records that; of an older one, the symbol
//! tables of the kernelcaches rda knows say it: a name equal to the
//! kernelcache's symbol at that address is no work of the database's.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde_json::{Map, Value as Json, json};

use crate::app::App;
use crate::error::Result;
use crate::session::Session;
use crate::store;
use crate::workspace::Workspace;

/// The kernelcache that named the last database's addresses: the first to
/// ask for the next one (`prune` goes through a build's kexts).
static LAST: Mutex<Option<PathBuf>> = Mutex::new(None);

/// `export`'s `images` for the database of `s`: the names its addresses in
/// the kernel have in a kernelcache rda knows. None: every name there is
/// recorded, or no kernelcache here has them.
pub fn of(app: &App, s: &Session) -> Result<Option<Json>> {
    // on `export`'s time: it may wait behind this command's own work
    let time = Some(s.opts.open_timeout);
    let r = s.call("sym_unrecorded", json!({}), time)?;
    let eas: Vec<u64> = r.value["data"]["addresses"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|a| u64::from_str_radix(a.as_str()?, 16).ok())
        .collect();
    if eas.is_empty() {
        return Ok(None);
    }
    let mut last = LAST
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut images: Vec<Json> = Vec::new();
    for file in last.clone().into_iter().chain(known(app, last.as_deref())) {
        let Ok(found) = crate::kc::symbols(&file, &eas) else {
            continue; // cut short, or gone since
        };
        if found.is_empty() {
            continue;
        }
        let whole = found.len() * 2 >= eas.len(); // its own build: another's code is elsewhere
        let names: Map<String, Json> = found
            .into_iter()
            .map(|(ea, name)| (format!("{ea:08x}"), json!(name)))
            .collect();
        images.push(names.into());
        if whole {
            *last = Some(file);
            break;
        }
    }
    Ok((!images.is_empty()).then(|| images.into()))
}

/// The kernelcaches rda knows, but `last`: the store's copies, and those
/// this workspace and the others rda used name.
fn known(app: &App, last: Option<&Path>) -> Vec<PathBuf> {
    let others = store::workspaces()
        .into_iter()
        .filter(|d| app.ws.dir.as_ref() != Some(d))
        .filter_map(|d| Workspace::load(Some(d)).ok());
    let named = app
        .ws
        .dbs
        .iter()
        .cloned()
        .chain(others.flat_map(|w| w.dbs))
        .map(|(_, e)| e.path);
    let mut out: Vec<PathBuf> = Vec::new();
    for p in named.chain(store::copies()) {
        let Ok(p) = std::fs::canonicalize(p) else {
            continue;
        };
        if last != Some(p.as_path()) && !out.contains(&p) && crate::kc::loader(&p).is_some() {
            out.push(p);
        }
    }
    out
}
