//! Two kernelcaches compared image by image, from the files alone: which
//! of the kernel and its kexts another build changed, and which of their
//! functions. `LC_FUNCTION_STARTS` bounds the functions, the symbol tables
//! name them, and a function is its instructions with what a link places
//! (addresses) masked.

mod cache;
mod code;
mod rows;

pub use cache::{Cache, Function};
pub use rows::{Images, functions, images};

use code::{branch, number};
use std::collections::{BTreeSet, HashMap};
use std::hash::Hash;
use std::io::Result;
use std::path::Path;

/// How a function differs from its match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// Its instructions.
    Code,
    /// What it calls, with the same instructions.
    Calls,
    /// The constants it moves into registers alone (a source line's number,
    /// a size, a flag): each once, here and there.
    Numbers(Vec<(String, String)>),
}

/// An image's functions in both, paired.
#[derive(Debug, Default)]
pub struct Compared {
    /// Those that differ.
    pub changed: Vec<(Function, Function, Change)>,
    pub only_a: Vec<Function>,
    pub only_b: Vec<Function>,
    /// How many are the same.
    pub same: usize,
}

impl Function {
    /// How `other`, its match, differs.
    fn change(&self, other: &Function) -> Option<Change> {
        // a callee with no symbol on a side says nothing; `b .` is what a
        // masked `B` out of the function is, but calls nothing
        let calls = self.calls.len() == other.calls.len()
            && (self.calls.iter().zip(&other.calls))
                .all(|(a, b)| a.is_none() || b.is_none() || a == b);
        if self.words == other.words {
            return (!calls).then_some(Change::Calls);
        }
        if !calls || self.words.len() != other.words.len() {
            return Some(Change::Code);
        }
        let mut numbers = Vec::new();
        for (&a, &b) in self.words.iter().zip(&other.words).filter(|(a, b)| a != b) {
            const IMM16: u32 = 0xffff << 5;
            // MOVN, MOVZ, MOVK
            if a & 0x1f80_0000 != 0x1280_0000 || a & !IMM16 != b & !IMM16 {
                return Some(Change::Code);
            }
            let pair = (number(a), number(b));
            if !numbers.contains(&pair) {
                numbers.push(pair);
            }
        }
        Some(Change::Numbers(numbers))
    }

    /// How alike two functions are: the share of their instructions both
    /// have, whatever the order and where their branches go.
    #[must_use]
    pub fn similarity(&self, other: &Function) -> f64 {
        let all = self.words.len() + other.words.len();
        if all == 0 {
            return 1.0;
        }
        let kind = |w: u32| branch(w, 0).map_or(w, |(_, mask)| w & !mask);
        let mut count: HashMap<u32, i32> = HashMap::new();
        for &w in &self.words {
            *count.entry(kind(w)).or_default() += 1;
        }
        let mut both = 0;
        for &w in &other.words {
            if let Some(n) = count.get_mut(&kind(w)).filter(|n| **n > 0) {
                *n -= 1;
                both += 2;
            }
        }
        f64::from(both) / all as f64
    }

    /// Its size in bytes, without what aligns the next.
    #[must_use]
    pub fn size(&self) -> usize {
        self.words.len() * 4
    }
}

/// Pairs an image's functions in two builds: by symbol and code, by symbol,
/// by code, then by place, one between two functions paired already.
#[must_use]
pub fn compare(a: Vec<Function>, b: Vec<Function>) -> Compared {
    let mut to = vec![None; a.len()];
    let mut taken = vec![false; b.len()];
    alike(&a, &b, &mut to, &mut taken, false, |f| {
        f.key.as_ref().map(|k| (k, &f.words))
    });
    // the compiler numbers a function's cold parts, in order
    alike(&a, &b, &mut to, &mut taken, false, |f| {
        f.name.as_ref().filter(|n| n.contains(".cold."))
    });
    alike(&a, &b, &mut to, &mut taken, false, |f| f.key.as_ref());
    alike(&a, &b, &mut to, &mut taken, false, |f| {
        Some((&f.words, &f.calls))
    });
    placed(&a, &b, &mut to, &mut taken);
    // copies of the same code, more of them on one side
    alike(&a, &b, &mut to, &mut taken, true, |f| Some(&f.words));
    let mut out = Compared::default();
    let mut there: Vec<Option<Function>> = b.into_iter().map(Some).collect();
    for (f, j) in a.into_iter().zip(to) {
        match j.and_then(|j: usize| there[j].take()) {
            None => out.only_a.push(f),
            Some(g) => match f.change(&g) {
                None => out.same += 1,
                Some(c) => out.changed.push((f, g, c)),
            },
        }
    }
    out.only_b = there.into_iter().flatten().collect();
    out
}

/// Pairs, in order, the functions left that have the same `key`, as many
/// on both sides (`any`: however many).
fn alike<'a, K: Eq + Hash>(
    a: &'a [Function],
    b: &'a [Function],
    to: &mut [Option<usize>],
    taken: &mut [bool],
    any: bool,
    key: impl Fn(&'a Function) -> Option<K>,
) {
    let mut left: HashMap<K, (Vec<usize>, Vec<usize>)> = HashMap::new();
    for (i, f) in a.iter().enumerate().filter(|(i, _)| to[*i].is_none()) {
        if let Some(k) = key(f) {
            left.entry(k).or_default().0.push(i);
        }
    }
    for (j, f) in b.iter().enumerate().filter(|(j, _)| !taken[*j]) {
        if let Some(here) = key(f).and_then(|k| left.get_mut(&k)) {
            here.1.push(j);
        }
    }
    for (here, there) in left.into_values() {
        if any || here.len() == there.len() {
            for (i, j) in here.into_iter().zip(there) {
                to[i] = Some(j);
                taken[j] = true;
            }
        }
    }
}

/// Pairs the functions left between two neighbours whose matches are
/// neighbours too, as many on both sides and half alike or more.
fn placed(a: &[Function], b: &[Function], to: &mut [Option<usize>], taken: &mut [bool]) {
    let mut i = 0;
    while i < a.len() {
        if to[i].is_some() {
            i += 1;
            continue;
        }
        let end = (i..a.len()).find(|&k| to[k].is_some()).unwrap_or(a.len());
        let from = if i == 0 {
            0
        } else {
            to[i - 1].map_or(0, |j| j + 1)
        };
        let until = if end == a.len() {
            b.len()
        } else {
            to[end].unwrap_or(0)
        };
        if until.checked_sub(from) == Some(end - i) && !taken[from..until].contains(&true) {
            for (i, j) in (i..end).zip(from..until) {
                if a[i].similarity(&b[j]) >= 0.5 {
                    to[i] = Some(j);
                    taken[j] = true;
                }
            }
        }
        i = end;
    }
}

/// The images that either has, by name.
#[must_use]
pub fn either<'a>(a: &'a Cache, b: &'a Cache) -> Vec<&'a str> {
    let all: BTreeSet<&str> = a.images().chain(b.images()).collect();
    all.into_iter().collect()
}

/// Two kernelcache files, read at once.
pub fn read(a: &Path, b: &Path) -> Result<(Cache, Cache)> {
    std::thread::scope(|s| {
        let a = s.spawn(|| Cache::read(a));
        let b = Cache::read(b);
        Ok((
            a.join().unwrap_or_else(|e| std::panic::resume_unwind(e))?,
            b?,
        ))
    })
}

#[cfg(test)]
mod tests;
