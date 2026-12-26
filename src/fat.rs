//! A fat Mach-O's slices (`rda_common::fat`). IDA opens a fat file's first
//! slice unasked; `rda open --arch` opens another, extracted into the store
//! as a binary of its own.

use std::path::Path;

use rda_common::fat;
pub use rda_common::fat::{Slice, names, thin_arch};

use crate::error::{Error, Result};

/// The slices of the fat file at `path`; None when it is no fat Mach-O.
pub fn read(path: &Path) -> Result<Option<Vec<Slice>>> {
    fat::read(path).map_err(|e| Error::Usage(format!("{}: {e}", path.display())))
}

/// The slice of `slices` named `arch`, of the file at `path`.
pub fn find<'a>(slices: &'a [Slice], arch: &str, path: &Path) -> Result<&'a Slice> {
    fat::find(slices, arch).ok_or_else(|| {
        Error::Usage(format!(
            "{} has no {arch} slice: it holds {}",
            path.display(),
            names(slices)
        ))
    })
}

/// Write `slice` of the file at `from` to `to`.
pub fn extract(from: &Path, slice: &Slice, to: &Path) -> Result<()> {
    fat::extract(from, slice, to)
        .map_err(|e| Error::Other(format!("{} slice of {}: {e}", slice.arch, from.display())))
}
