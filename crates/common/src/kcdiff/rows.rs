//! What two kernelcaches differ in, as the rows of a command's answer.

use rustc_hash::FxHashSet as HashSet;
use std::cmp::Reverse;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use serde_json::{Value as Json, json};

use super::{Cache, Change, Changed, Compared, Function, Pairs};
use crate::matching::pair::round;

/// The images of two kernelcaches, compared.
#[derive(Debug, Default)]
pub struct Images {
    /// One for each that differs, the most changed first, then one for each
    /// that only one of the two has.
    pub rows: Vec<Json>,
    /// How many are in both.
    pub both: usize,
    /// How many of those differ.
    pub differ: usize,
}

/// Every image of `a` and `b`, compared.
#[must_use]
pub fn images(a: &Cache, b: &Cache) -> Images {
    let (x, y): (HashSet<&str>, HashSet<&str>) = (a.images().collect(), b.images().collect());
    let both: Vec<&str> = a.images().filter(|n| y.contains(n)).collect();
    let mut found: Vec<(&str, Compared)> = compared(a, b, &both);
    found.retain(|(_, c)| !(c.changed.is_empty() && c.only_a.is_empty() && c.only_b.is_empty()));
    let numbers = |c: &Compared| {
        let of = |c: &&Changed| matches!(c.how, Change::Numbers(_));
        c.changed.iter().filter(of).count()
    };
    // then by name, as they came
    found.sort_by_key(|(_, c)| {
        let numbers = numbers(c);
        let code = c.changed.len() - numbers + c.only_a.len() + c.only_b.len();
        Reverse((code, numbers))
    });
    let mut rows: Vec<Json> = found
        .iter()
        .map(|(name, c)| {
            json!({
                "image": name,
                "changed": c.changed.len() - numbers(c),
                "numbers": numbers(c),
                "only_here": c.only_a.len(),
                "only_there": c.only_b.len(),
                "functions": c.changed.len() + c.only_a.len() + c.same,
            })
        })
        .collect();
    for (cache, other, only) in [(a, &y, "this"), (b, &x, "other")] {
        for name in cache.images().filter(|n| !other.contains(n)) {
            let n = cache.functions(name).len();
            rows.push(json!({"image": name, "only": only, "functions": n}));
        }
    }
    Images {
        rows,
        both: both.len(),
        differ: found.len(),
    }
}

/// Each of `images` compared, in order, several at a time.
fn compared<'a>(a: &Cache, b: &Cache, images: &[&'a str]) -> Vec<(&'a str, Compared)> {
    let mut all: Vec<(usize, Mutex<Pairs>)> = spread(images, |name| {
        Mutex::new(Pairs::new(a.functions(name), b.functions(name)))
    })
    .into_iter()
    .enumerate()
    .collect();
    // the kernel takes as long as all its kexts: the longest first
    let open = |p: &Mutex<Pairs>| p.lock().map_or(0, |p| p.open());
    all.sort_by_cached_key(|(_, p)| Reverse(open(p)));
    spread(&all, |(i, p)| {
        if let Ok(mut p) = p.lock()
            && p.open() > 0
        {
            p.matched(&a.program(images[*i]), &b.program(images[*i]));
        }
    });
    all.sort_by_key(|(i, _)| *i);
    let done = |(i, p): (usize, Mutex<Pairs>)| {
        let p = p.into_inner().unwrap_or_else(PoisonError::into_inner);
        (images[i], p.done())
    };
    all.into_iter().map(done).collect()
}

/// `f` of each of `items`, in order, on several cores, each taking the next
/// when it is done with one.
fn spread<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let workers = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(8);
    let mut out: Vec<(usize, R)> = std::thread::scope(|s| {
        let work = || {
            let mut mine = Vec::new();
            loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(item) = items.get(i) else {
                    return mine;
                };
                mine.push((i, f(item)));
            }
        };
        let threads: Vec<_> = (0..workers).map(|_| s.spawn(work)).collect();
        let done = threads
            .into_iter()
            .map(|t| t.join().unwrap_or_else(|e| std::panic::resume_unwind(e)));
        done.flatten().collect()
    });
    out.sort_by_key(|(i, _)| *i);
    out.into_iter().map(|(_, r)| r).collect()
}

/// The functions of one image that differ: those one side has alone, then
/// the least alike. One without a symbol is `unnamed` and its address.
#[must_use]
pub fn functions(c: &Compared, unnamed: impl Fn(u64) -> String) -> Vec<Json> {
    let label = |f: &Function| {
        let name = f.name.as_deref();
        name.map_or_else(|| unnamed(f.address), readable)
    };
    let at = |f: &Function| format!("{:08x}", f.address);
    let mut rows = Vec::new();
    for f in &c.only_a {
        rows.push(json!({"name": label(f), "address": at(f), "only": "this", "size": f.size()}));
    }
    for f in &c.only_b {
        rows.push(
            json!({"other": label(f), "other_address": at(f), "only": "other", "size": f.size()}),
        );
    }
    let mut changed: Vec<_> = (c.changed.iter())
        .map(|c| {
            let numbers = matches!(c.how, Change::Numbers(_));
            (numbers, c.here.similarity(&c.there), c)
        })
        .collect();
    changed.sort_by(|x, y| x.0.cmp(&y.0).then(x.1.total_cmp(&y.1)));
    for (_, similarity, c) in changed {
        let (f, g) = (&c.here, &c.there);
        let (what, numbers) = match &c.how {
            Change::Code => ("code", None),
            Change::Calls => ("calls", None),
            Change::Numbers(n) => ("numbers", Some(pairs(n))),
        };
        let mut row = json!({"name": label(f), "address": at(f)});
        if f.name.is_none() || label(g) != label(f) {
            row["other"] = label(g).into();
        }
        row["other_address"] = at(g).into();
        row["similarity"] = round(similarity).into();
        if let Some(sure) = c.confidence {
            row["confidence"] = round(sure).into();
        }
        row["changed"] = what.into();
        if let Some(n) = numbers {
            row["numbers"] = n.into();
        }
        row["size"] = f.size().into();
        rows.push(row);
    }
    rows
}

/// The first few numbers a build changed: `0x10 -> 0x11, … 3 more`.
fn pairs(all: &[(String, String)]) -> String {
    let first = all.iter().take(4).map(|(a, b)| format!("{a} -> {b}"));
    let mut said: Vec<String> = first.collect();
    if all.len() > 4 {
        said.push(format!("… {} more", all.len() - 4));
    }
    said.join(", ")
}

/// A symbol as it is printed: a C++ one demangled, without parameters, and
/// with what a compiler adds to a copy (`.cold.1`).
fn readable(symbol: &str) -> String {
    let options = cpp_demangle::DemangleOptions::new()
        .no_params()
        .no_return_type();
    let base = symbol.strip_suffix("_vfpthunk_").unwrap_or(symbol);
    let base = base.split_once('.').map_or(base, |(b, _)| b);
    base.strip_prefix('_')
        .filter(|s| s.starts_with("_Z"))
        .and_then(|s| cpp_demangle::Symbol::new(s).ok())
        .and_then(|s| s.demangle_with_options(&options).ok())
        .map_or_else(
            || symbol.to_string(),
            |name| format!("{name}{}", &symbol[base.len()..]),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_as_they_are_printed() {
        for (symbol, name) in [
            ("__ZN3Foo3barEi", "Foo::bar"),
            ("__ZN3FooD1Ev.cold.1", "Foo::~Foo.cold.1"),
            ("_IOLog", "_IOLog"),
        ] {
            assert_eq!(readable(symbol), name);
        }
    }

    #[test]
    fn many_numbers_are_a_few_and_how_many_more() {
        let all: Vec<(String, String)> = (0..6).map(|i| (i.to_string(), "9".into())).collect();
        assert_eq!(pairs(&all[..1]), "0 -> 9");
        assert_eq!(pairs(&all), "0 -> 9, 1 -> 9, 2 -> 9, 3 -> 9, … 2 more");
    }
}
