//! `diff images`: two kernelcaches, image by image, from their files.

use std::path::PathBuf;

use rda_common::kcdiff;

use crate::app::App;
use crate::cli::QueryOpts;
use crate::cmds::{list_local, usage};
use crate::error::Result;
use crate::say;
use crate::store;

/// The kernelcache file `name` is, or the one its database was made from
/// (`None`: this database's): its input, else the copy beside it.
fn kernelcache(app: &App, name: Option<&str>) -> Result<PathBuf> {
    let is = |p: &PathBuf| crate::kc::loader(p).is_some();
    if let Some(n) = name.filter(|n| app.ws.alias(n).is_none()) {
        let file = app.cwd.join(n);
        if is(&file) {
            return Ok(file);
        }
    }
    let db = name.map_or_else(|| app.db(), |n| app.resolve(n))?;
    if is(&db.input) {
        return Ok(db.input);
    }
    if let Some(i) = store::input_of(&db.idb).filter(|i| !i.gone && is(&i.path)) {
        return Ok(i.path);
    }
    // `KC` beside `KC.i64` and `KC.AGXG15C.i64`
    let mut file = db.idb.clone();
    while file.extension().is_some() {
        file.set_extension("");
        if is(&file) {
            return Ok(file);
        }
    }
    Err(usage(format!(
        "{} is not a kernelcache, and no kernelcache is where its database was made from or beside it: diff images compares two files (diff prog: any two databases)",
        name.map_or_else(|| db.input.display().to_string(), str::to_string)
    )))
}

/// Which images of a kernelcache another build changed, the most changed
/// first, or the functions of one it did.
pub(super) fn diff_images(
    app: &App,
    other: &str,
    image: Option<&str>,
    q: &QueryOpts,
) -> Result<String> {
    crate::plan::Plan::build(&q.to_plan(None), None, None)?; // a bad filter fails before the work
    let (here, there) = (
        kernelcache(app, app.cli.db.as_deref())?,
        kernelcache(app, Some(other))?,
    );
    if here.canonicalize().ok() == there.canonicalize().ok() {
        return Err(usage("diff images --vs OTHER: OTHER is this kernelcache"));
    }
    let (a, b) = kcdiff::read(&here, &there).map_err(|e| usage(e.to_string()))?;
    if let Some(name) = image {
        let name = *crate::kc::named(&kcdiff::either(&a, &b), |n| n, name)?;
        let c = kcdiff::compare(a.functions(name), b.functions(name));
        say::note(
            app.cli.quiet,
            &format!(
                "{name}: {} functions the same, {} changed, {} only here, {} only in {other}",
                c.same,
                c.changed.len(),
                c.only_a.len(),
                c.only_b.len()
            ),
        );
        let rows = kcdiff::functions(&c, |at| format!("sub_{at:X}"));
        return list_local(app, rows, q, true);
    }
    let c = kcdiff::images(&a, &b);
    say::note(
        app.cli.quiet,
        &format!(
            "{} images in both: {} differ, {} have the same code (what it reads, strings and tables, isn't compared); `rda diff images IMAGE --vs {}` lists one's functions",
            c.both,
            c.differ,
            c.both - c.differ,
            say::shell_word(other)
        ),
    );
    list_local(app, c.rows, q, true)
}
