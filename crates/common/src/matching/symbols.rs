//! Symbols as two builds have them.

use rustc_hash::FxHashSet as HashSet;

use super::fingerprint::Function;

/// Both have a symbol, and none is the other's.
#[must_use]
pub fn apart(f: &Function, g: &Function) -> bool {
    let keys = |f: &Function| -> HashSet<String> {
        let own = f.symbols.iter().filter(|s| !numbered(s));
        own.map(|s| symbol_key(s).to_string())
            .chain(f.import.clone())
            .collect()
    };
    let (x, y) = (keys(f), keys(g));
    !x.is_empty() && !y.is_empty() && x.is_disjoint(&y)
}

/// The compiler numbers these as it makes them, or marks code with them:
/// another build's of one name is another function.
pub fn numbered(symbol: &str) -> bool {
    symbol.starts_with(".L")
        || marks(symbol)
        || symbol
            .trim_start_matches('_')
            .strip_prefix("OUTLINED_FUNCTION_")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
}

/// What follows is code or data (`$x`, `$d.12`), of a processor
/// (`$xrv64i2p1_m2p0`): ELF's symbols for a disassembler.
fn marks(symbol: &str) -> bool {
    symbol
        .strip_prefix(['$'])
        .and_then(|s| s.strip_prefix(['a', 'd', 't', 'x']))
        .is_some_and(|s| s.is_empty() || s.starts_with('.') || s.starts_with("rv"))
}

/// A symbol without the number a link adds to a local one's (`….4105`).
#[must_use]
pub fn symbol_key(s: &str) -> &str {
    match s.rsplit_once('.') {
        Some((base, n))
            if !base.is_empty() && !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()) =>
        {
            base
        }
        _ => s,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_of_one_build() {
        for s in [
            "_OUTLINED_FUNCTION_12",
            ".Lpcrel_hi0",
            "$x",
            "$d.12",
            "$xrv64i2p1_m2p0",
        ] {
            assert!(numbered(s), "{s}");
        }
        for s in ["main", "_OUTLINED_FUNCTION_", "$xs", "$s4main", ".init"] {
            assert!(!numbered(s), "{s}");
        }
    }
}
