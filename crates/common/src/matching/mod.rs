//! Two builds of a program compared: their functions matched by what a
//! disassembler tells of each (`fingerprint`).

pub mod align;
pub mod content;
pub mod evidence;
pub mod fingerprint;
pub mod matcher;
pub mod pair;
pub mod symbols;
#[cfg(test)]
mod tests;

/// Which matcher this is, by its sources: another finds the matches kept of
/// this one again.
pub const ID: &str = env!("RDA_COMMON_MATCHING");

/// `f` of each of `items`, in order, on every core.
pub(crate) fn each<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    let part = items.len().div_ceil(cores).max(16);
    if part >= items.len() {
        return items.iter().map(f).collect();
    }
    std::thread::scope(|s| {
        let running: Vec<_> = items
            .chunks(part)
            .map(|c| s.spawn(|| c.iter().map(&f).collect::<Vec<R>>()))
            .collect();
        running
            .into_iter()
            .flat_map(|t| t.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
            .collect()
    })
}
