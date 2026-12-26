//! `--fields`: which there are, and an object with those alone.

use serde_json::Value as Json;

use super::Columns;
use crate::error::Result;

/// `flag` (a filter that kept nothing, a sort) reads a field no row has (a
/// typo, or one rows leave out when false or empty): a note naming it.
pub(super) fn absent_fields(rows: &[Json], flag: &str, fields: &[&str]) {
    let objects = || rows.iter().filter_map(Json::as_object);
    if objects().next().is_none() {
        return;
    }
    let mut missing: Vec<&str> = fields
        .iter()
        .copied()
        .filter(|f| !objects().any(|m| m.contains_key(*f)))
        .collect();
    missing.dedup();
    if missing.is_empty() {
        return;
    }
    let have = fields_of(rows);
    crate::say::note(
        false,
        &format!(
            "{flag}: no row has {} (fields here: {}; rows leave out false and empty ones)",
            missing.join(", "),
            have.join(", ")
        ),
    );
}

/// The fields the rows have, in the order met.
fn fields_of(rows: &[Json]) -> Vec<&str> {
    let mut have: Vec<&str> = Vec::new();
    for k in rows
        .iter()
        .filter_map(Json::as_object)
        .flat_map(|m| m.keys())
    {
        if !have.contains(&k.as_str()) {
            have.push(k);
        }
    }
    have
}

/// `--fields` naming nothing the rows have would print blank lines: an
/// error listing the fields there are, and for `count` the flag that
/// counts. (One missing name among others is fine: optional fields are
/// absent from rows that lack them.)
pub(super) fn check_fields(rows: &[Json], names: &[String]) -> Result<()> {
    let objects = || rows.iter().filter_map(Json::as_object);
    if objects().next().is_none() || names.iter().any(|n| objects().any(|m| m.contains_key(n))) {
        return Ok(());
    }
    let have = fields_of(rows);
    let count = if names.iter().any(|n| n == "count") {
        "; --count prints the row count"
    } else {
        ""
    };
    Err(crate::error::Error::Usage(format!(
        "--fields {}: no row has it (fields here: {}){count}",
        names.join(","),
        have.join(", ")
    )))
}

/// `--fields` on one object (`fn get`, `class get`): its fields kept, in
/// order, or `-a,b` dropped.
pub fn project_object(mut v: Json, fields: &str) -> Result<Json> {
    let columns = Columns::parse(fields)?;
    if let Columns::Keep(names) = &columns {
        check_fields(std::slice::from_ref(&v), names)?;
    }
    columns.apply(&mut v);
    Ok(v)
}
