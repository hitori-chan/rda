//! `rda gui install|uninstall`: rda's IDA plugin, which registers the
//! database open in IDA's GUI with ida-nexus, so rda works on it through
//! that IDA instead of refusing it (`plugin/rda_plugin.py`).

use std::path::PathBuf;

use serde_json::json;

use super::message;
use crate::app::App;
use crate::error::{Error, Result};

const ENTRY: &str = include_str!("../../plugin/rda_plugin.py");
const ENTRY_NAME: &str = "rda_plugin.py";

/// IDA's user directory: the first of `$IDAUSR`, else `~/.idapro`.
#[must_use]
pub fn user_dir() -> PathBuf {
    std::env::var_os("IDAUSR")
        .and_then(|v| std::env::split_paths(&v).next())
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| crate::pkg::home().join(".idapro"))
}

#[must_use]
pub fn plugin_dir() -> PathBuf {
    user_dir().join("plugins/rda")
}

fn descriptor() -> String {
    let d = json!({
        "IDAMetadataDescriptorVersion": 1,
        "plugin": {
            "name": "rda",
            "entryPoint": ENTRY_NAME,
            "version": env!("CARGO_PKG_VERSION"),
            "idaVersions": ">=9.5",
            "description": "Shares the database open in IDA's GUI with rda (and other ida-nexus clients)",
            "categories": ["api-scripting-and-automation"],
            "keywords": ["rda", "ida-nexus"],
        }
    });
    serde_json::to_string_pretty(&d).unwrap_or_default() + "\n"
}

/// Installed, and whether it is this rda's (its files as this rda writes them).
#[must_use]
pub fn state() -> (bool, bool) {
    let dir = plugin_dir();
    let entry = std::fs::read_to_string(dir.join(ENTRY_NAME)).ok();
    let desc = std::fs::read_to_string(dir.join("ida-plugin.json")).ok();
    (
        entry.is_some(),
        entry.as_deref() == Some(ENTRY) && desc.as_deref() == Some(descriptor().as_str()),
    )
}

pub fn install(app: &App) -> Result<String> {
    let dir = plugin_dir();
    let io = |e: std::io::Error| Error::Other(format!("{}: {e}", dir.display()));
    std::fs::create_dir_all(&dir).map_err(io)?;
    std::fs::write(dir.join(ENTRY_NAME), ENTRY).map_err(io)?;
    std::fs::write(dir.join("ida-plugin.json"), descriptor()).map_err(io)?;
    let msg = format!(
        "installed {}: IDA's GUI shares the database it opens next with rda",
        dir.display()
    );
    Ok(message(app, &msg))
}

pub fn uninstall(app: &App) -> Result<String> {
    let dir = plugin_dir();
    if !dir.join(ENTRY_NAME).exists() {
        return Ok(message(app, &format!("not installed ({})", dir.display())));
    }
    for f in [ENTRY_NAME, "ida-plugin.json"] {
        let _ = std::fs::remove_file(dir.join(f));
    }
    std::fs::remove_dir(&dir).map_err(|e| {
        Error::Other(format!(
            "{}: {e} (other files are in it: left as it is)",
            dir.display()
        ))
    })?;
    Ok(message(app, &format!("removed {}", dir.display())))
}
